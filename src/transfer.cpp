#include "transfer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <asio.hpp>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

#include "crypto.hpp"
#include "discovery.hpp"
#include "net_ifaces.hpp"
#include "utils.hpp"

namespace fileshare {

namespace fs = std::filesystem;
using asio::ip::tcp;
using Clock = std::chrono::steady_clock;

namespace {

constexpr uint64_t kCheckpointIntervalBytes = 4ULL * 1024ULL * 1024ULL;  // 4 MiB

// Async-signal-safe flag for CLI SIGINT / SIGTERM handling
volatile std::sig_atomic_t g_signal_cancelled = 0;

void handle_posix_signal(int) {
    g_signal_cancelled = 1;
}

struct SignalGuard {
    bool active = false;
    void (*prev_int)(int) = nullptr;
    void (*prev_term)(int) = nullptr;

    explicit SignalGuard(bool enable) : active(enable) {
        if (active) {
            g_signal_cancelled = 0;
            prev_int = std::signal(SIGINT, handle_posix_signal);
            prev_term = std::signal(SIGTERM, handle_posix_signal);
        }
    }
    ~SignalGuard() {
        if (active) {
            std::signal(SIGINT, prev_int);
            std::signal(SIGTERM, prev_term);
        }
    }
};

struct PartMeta {
    Sha256Digest sha256{};
    uint64_t file_size = 0;
    uint32_t chunk_size = 0;
    uint64_t verified_bytes = 0;
};

bool write_part_meta(const fs::path& meta_path, const PartMeta& meta) {
    std::ofstream out(meta_path, std::ios::trunc);
    if (!out) return false;
    out << Sha256::to_hex(meta.sha256) << "\n"
        << meta.file_size << "\n"
        << meta.chunk_size << "\n"
        << meta.verified_bytes << "\n";
    out.flush();
    return out.good();
}

bool read_part_meta(const fs::path& meta_path, PartMeta& out_meta) {
    std::ifstream in(meta_path);
    if (!in) return false;
    std::string hex;
    if (!(in >> hex >> out_meta.file_size >> out_meta.chunk_size >> out_meta.verified_bytes)) {
        return false;
    }
    return Sha256::from_hex(hex, out_meta.sha256);
}

void tune_socket_fd(int fd) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    // Enable TCP keepalive so dropped Wi-Fi peers are detected cleanly without hanging.
    // Leave SO_SNDBUF / SO_RCVBUF unset so Linux's TCP auto-tuning optimizes for Wi-Fi & 1GbE.
    ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
    int idle = 10;
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
    int intvl = 5;
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
    int cnt = 3;
    ::setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
}

// Deterministic non-blocking poll()-based I/O session:
// - Zero dangling async callbacks or timer races
// - Resets idle timeout on EVERY partial send/recv progress (never falsely times out on slow links)
// - Instant (<= 100ms) cancellation from GUI button or SIGINT/SIGTERM
// - Uses MSG_NOSIGNAL so abrupt peer disconnects never trigger SIGPIPE
class IoSession {
public:
    IoSession(int timeout_sec, bool install_signals = true, std::atomic<bool>* external_cancel = nullptr)
        : sig_guard_(install_signals),
          io_(),
          socket_(io_),
          timeout_sec_(timeout_sec),
          install_signals_(install_signals),
          external_cancel_(external_cancel) {}

    ~IoSession() { close(); }

    asio::io_context& io() { return io_; }
    bool is_open() const { return socket_.is_open(); }

    bool cancelled() const {
        if (install_signals_ && g_signal_cancelled != 0) return true;
        if (external_cancel_ && external_cancel_->load()) return true;
        return false;
    }

    bool connect(const std::vector<tcp::endpoint>& endpoints, std::string& err_msg) {
        if (cancelled()) {
            err_msg = "Cancelled";
            return false;
        }
        std::string last_err = "No endpoints to connect to";

        for (const auto& ep : endpoints) {
            if (cancelled()) {
                err_msg = "Cancelled";
                return false;
            }
            close();
            asio::error_code ec;
            socket_.open(ep.protocol(), ec);
            if (ec) {
                last_err = "Socket open failed: " + ec.message();
                continue;
            }
            socket_.non_blocking(true, ec);
            if (ec) {
                last_err = "Failed to set non-blocking mode: " + ec.message();
                close();
                continue;
            }

            int fd = socket_.native_handle();
            int rc = ::connect(fd, ep.data(), static_cast<socklen_t>(ep.size()));
            if (rc == 0) {
                tune_socket_fd(fd);
                return true;
            }
            if (errno != EINPROGRESS) {
                last_err = std::string("Connect failed: ") + std::strerror(errno);
                close();
                continue;
            }

            bool timed_out = false;
            if (!poll_fd(fd, POLLOUT, timeout_sec_, timed_out, last_err)) {
                close();
                if (cancelled()) {
                    err_msg = "Cancelled";
                    return false;
                }
                if (timed_out) {
                    last_err = "Connection timed out after " + std::to_string(timeout_sec_) + "s";
                }
                continue;
            }

            int so_err = 0;
            socklen_t so_len = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
                last_err = std::string("Connect failed: ") + std::strerror(so_err ? so_err : errno);
                close();
                continue;
            }

            tune_socket_fd(fd);
            return true;
        }

        err_msg = last_err;
        return false;
    }

    bool accept(tcp::acceptor& acceptor, int accept_timeout_sec, std::string& err_msg) {
        if (cancelled()) {
            err_msg = "Cancelled";
            return false;
        }
        asio::error_code ec;
        acceptor.non_blocking(true, ec);
        int listen_fd = acceptor.native_handle();
        auto start = Clock::now();

        while (true) {
            if (cancelled()) {
                err_msg = "Cancelled";
                return false;
            }

            acceptor.accept(socket_, ec);
            if (!ec) {
                socket_.non_blocking(true, ec);
                tune_socket_fd(socket_.native_handle());
                return true;
            }
            if (ec != asio::error::would_block && ec != asio::error::try_again) {
                err_msg = "Accept failed: " + ec.message();
                return false;
            }

            int wait_ms = 100;
            if (accept_timeout_sec > 0) {
                double elapsed = std::chrono::duration<double>(Clock::now() - start).count();
                if (elapsed >= static_cast<double>(accept_timeout_sec)) {
                    err_msg = "Accept timed out after " + std::to_string(accept_timeout_sec) + "s";
                    return false;
                }
            }

            struct pollfd pfd{};
            pfd.fd = listen_fd;
            pfd.events = POLLIN;
            int pr = ::poll(&pfd, 1, wait_ms);
            if (pr < 0 && errno != EINTR) {
                err_msg = std::string("Accept poll failed: ") + std::strerror(errno);
                return false;
            }
        }
    }

    // Reads exactly `len` bytes. Resets idle timer whenever ANY byte makes progress.
    bool read_exact(void* data, size_t len, std::string& err_msg, int override_timeout_sec = -1) {
        if (len == 0) return true;
        if (!socket_.is_open()) {
            err_msg = "Socket is closed";
            return false;
        }

        const int eff_timeout = (override_timeout_sec >= 0) ? override_timeout_sec : timeout_sec_;
        int fd = socket_.native_handle();
        uint8_t* ptr = static_cast<uint8_t*>(data);
        size_t done = 0;
        auto last_progress = Clock::now();
        int last_outq = -1;

        while (done < len) {
            if (cancelled()) {
                close();
                err_msg = "Cancelled";
                return false;
            }

            ssize_t n = ::recv(fd, ptr + done, len - done, MSG_NOSIGNAL);
            if (n > 0) {
                done += static_cast<size_t>(n);
                last_progress = Clock::now();
                continue;
            }
            if (n == 0) {
                close();
                err_msg = "Peer closed connection unexpectedly";
                return false;
            }
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                int e = errno;
                close();
                err_msg = std::string("Read failed: ") + std::strerror(e);
                return false;
            }

            // If kernel TCP send buffer is still actively draining to the peer (e.g. waiting for
            // VerifyResult on a slow/throttled link), count ACKed outgoing bytes as live progress!
            int cur_outq = 0;
            if (::ioctl(fd, TIOCOUTQ, &cur_outq) == 0) {
                if (last_outq >= 0 && cur_outq < last_outq) {
                    last_progress = Clock::now();
                }
                last_outq = cur_outq;
            }

            // Wait for data up to remaining idle timeout
            if (eff_timeout > 0) {
                double idle = std::chrono::duration<double>(Clock::now() - last_progress).count();
                if (idle >= static_cast<double>(eff_timeout)) {
                    close();
                    err_msg = "Read timed out after " + std::to_string(eff_timeout) + "s (no data received)";
                    return false;
                }
            }

            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int pr = ::poll(&pfd, 1, 100);
            if (pr < 0 && errno != EINTR) {
                int e = errno;
                close();
                err_msg = std::string("Read poll failed: ") + std::strerror(e);
                return false;
            }
            if (pr > 0 && (pfd.revents & POLLNVAL)) {
                close();
                err_msg = "Socket closed unexpectedly";
                return false;
            }
        }
        return true;
    }

    // Writes all `len` bytes. Resets idle timer whenever ANY byte makes progress.
    bool write_all(const void* data, size_t len, std::string& err_msg, int override_timeout_sec = -1) {
        if (len == 0) return true;
        if (!socket_.is_open()) {
            err_msg = "Socket is closed";
            return false;
        }

        const int eff_timeout = (override_timeout_sec >= 0) ? override_timeout_sec : timeout_sec_;
        int fd = socket_.native_handle();
        const uint8_t* ptr = static_cast<const uint8_t*>(data);
        size_t done = 0;
        auto last_progress = Clock::now();

        while (done < len) {
            if (cancelled()) {
                close();
                err_msg = "Cancelled";
                return false;
            }

            ssize_t n = ::send(fd, ptr + done, len - done, MSG_NOSIGNAL);
            if (n > 0) {
                done += static_cast<size_t>(n);
                last_progress = Clock::now();
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                int e = errno;
                close();
                err_msg = std::string("Write failed: ") + std::strerror(e);
                return false;
            }

            if (eff_timeout > 0) {
                double idle = std::chrono::duration<double>(Clock::now() - last_progress).count();
                if (idle >= static_cast<double>(eff_timeout)) {
                    close();
                    err_msg = "Write timed out after " + std::to_string(eff_timeout) + "s (no network progress)";
                    return false;
                }
            }

            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            int pr = ::poll(&pfd, 1, 100);
            if (pr < 0 && errno != EINTR) {
                int e = errno;
                close();
                err_msg = std::string("Write poll failed: ") + std::strerror(e);
                return false;
            }
            if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen);
                close();
                err_msg = std::string("Write failed: ") +
                          (so_err ? std::strerror(so_err) : "Peer disconnected");
                return false;
            }
        }
        return true;
    }

    void close() {
        if (socket_.is_open()) {
            asio::error_code ignore;
            socket_.shutdown(tcp::socket::shutdown_both, ignore);
            socket_.close(ignore);
        }
    }

private:
    bool poll_fd(int fd, short events, int timeout_sec, bool& timed_out, std::string& err_msg) {
        auto start = Clock::now();
        while (true) {
            if (cancelled()) {
                err_msg = "Cancelled";
                return false;
            }
            if (timeout_sec > 0) {
                double elapsed = std::chrono::duration<double>(Clock::now() - start).count();
                if (elapsed >= static_cast<double>(timeout_sec)) {
                    timed_out = true;
                    return false;
                }
            }
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = events;
            int pr = ::poll(&pfd, 1, 100);
            if (pr > 0) return true;
            if (pr < 0 && errno != EINTR) {
                err_msg = std::string("Poll failed: ") + std::strerror(errno);
                return false;
            }
        }
    }

    SignalGuard sig_guard_;
    asio::io_context io_;
    tcp::socket socket_;
    int timeout_sec_;
    bool install_signals_;
    std::atomic<bool>* external_cancel_;
};

// ==================== FSH3 Encrypted / Framed Channel ====================

class SecureChannel {
public:
    explicit SecureChannel(IoSession& session) : session_(session) {}

    bool is_encrypted() const { return encrypted_; }
    const std::string& sas_code() const { return sas_code_; }

    bool handshake_client(bool want_encrypt, double& out_ms, std::string& err_msg) {
        auto t0 = Clock::now();
        Key32 priv{}, pub{};
        if (want_encrypt) {
            if (!random_bytes(priv.data(), priv.size())) {
                err_msg = "Failed to generate cryptographic random bytes";
                return false;
            }
            pub = x25519_public_from_private(priv);
        }

        uint8_t hello[kKeyHelloSize] = {};
        std::memcpy(hello, kProtocolMagic, 4);
        hello[4] = kProtocolVersion;
        hello[5] = want_encrypt ? kFlagEncrypted : 0;
        std::memcpy(hello + 6, pub.data(), 32);

        if (!session_.write_all(hello, sizeof(hello), err_msg)) return false;

        uint8_t peer_hello[kKeyHelloSize] = {};
        if (!session_.read_exact(peer_hello, sizeof(peer_hello), err_msg)) return false;

        if (std::memcmp(peer_hello, kProtocolMagic, 4) != 0 || peer_hello[4] != kProtocolVersion) {
            err_msg = "Protocol version mismatch during handshake";
            return false;
        }
        bool peer_enc = (peer_hello[5] & kFlagEncrypted) != 0;
        if (peer_enc != want_encrypt) {
            err_msg = peer_enc ? "Receiver requires encryption (remove --no-encrypt)"
                               : "Receiver has encryption disabled (downgrade rejected)";
            return false;
        }

        if (want_encrypt) {
            Key32 peer_pub{};
            std::memcpy(peer_pub.data(), peer_hello + 6, 32);
            if (!derive_keys(/*is_client=*/true, priv, pub, peer_pub, err_msg)) return false;
            encrypted_ = true;
        }
        out_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        return true;
    }

    bool handshake_server(bool want_encrypt, double& out_ms, std::string& err_msg) {
        auto t0 = Clock::now();
        uint8_t peer_hello[kKeyHelloSize] = {};
        if (!session_.read_exact(peer_hello, sizeof(peer_hello), err_msg)) return false;

        if (std::memcmp(peer_hello, kProtocolMagic, 4) != 0 || peer_hello[4] != kProtocolVersion) {
            err_msg = "Protocol version mismatch or invalid magic";
            return false;
        }
        bool peer_enc = (peer_hello[5] & kFlagEncrypted) != 0;

        Key32 priv{}, pub{};
        if (want_encrypt) {
            if (!random_bytes(priv.data(), priv.size())) {
                err_msg = "Failed to generate cryptographic random bytes";
                return false;
            }
            pub = x25519_public_from_private(priv);
        }

        uint8_t resp[kKeyHelloSize] = {};
        std::memcpy(resp, kProtocolMagic, 4);
        resp[4] = kProtocolVersion;
        resp[5] = want_encrypt ? kFlagEncrypted : 0;
        std::memcpy(resp + 6, pub.data(), 32);
        if (!session_.write_all(resp, sizeof(resp), err_msg)) return false;

        if (peer_enc != want_encrypt) {
            err_msg = peer_enc ? "Sender requires encryption (remove --no-encrypt)"
                               : "Sender attempted unencrypted connection (rejected)";
            return false;
        }

        if (want_encrypt) {
            Key32 peer_pub{};
            std::memcpy(peer_pub.data(), peer_hello + 6, 32);
            if (!derive_keys(/*is_client=*/false, priv, pub, peer_pub, err_msg)) return false;
            encrypted_ = true;
        }
        out_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        return true;
    }

    bool write_frame_inplace(uint8_t* buf, uint32_t payload_len, std::string& err_msg,
                             int override_timeout_sec = -1) {
        write_u32_be(buf, payload_len);
        size_t total_wire = kFrameLenSize + payload_len;
        if (encrypted_) {
            Tag16 tag{};
            chacha20_poly1305_encrypt(tx_key_, make_counter_nonce(tx_seq_++),
                                      buf, kFrameLenSize,
                                      buf + kFrameLenSize, payload_len,
                                      buf + kFrameLenSize, tag);
            std::memcpy(buf + kFrameLenSize + payload_len, tag.data(), kAeadTagSize);
            total_wire += kAeadTagSize;
        }
        return session_.write_all(buf, total_wire, err_msg, override_timeout_sec);
    }

    bool write_small_frame(const uint8_t* payload, uint32_t payload_len, std::string& err_msg,
                           int override_timeout_sec = -1) {
        std::vector<uint8_t> tmp(kFrameLenSize + payload_len + kAeadTagSize);
        if (payload_len > 0) {
            std::memcpy(tmp.data() + kFrameLenSize, payload, payload_len);
        }
        return write_frame_inplace(tmp.data(), payload_len, err_msg, override_timeout_sec);
    }

    bool read_frame(std::vector<uint8_t>& buf, uint32_t max_len, uint32_t& out_len,
                    bool& out_auth_failed, std::string& err_msg,
                    int override_timeout_sec = -1) {
        out_auth_failed = false;
        uint8_t len_hdr[kFrameLenSize] = {};
        if (!session_.read_exact(len_hdr, kFrameLenSize, err_msg, override_timeout_sec)) return false;

        uint32_t frame_len = read_u32_be(len_hdr);
        if (frame_len == 0 || frame_len > max_len) {
            err_msg = "Invalid frame length: " + std::to_string(frame_len);
            return false;
        }

        size_t wire_body = frame_len + (encrypted_ ? kAeadTagSize : 0);
        if (buf.size() < wire_body) {
            buf.resize(wire_body);
        }
        if (!session_.read_exact(buf.data(), wire_body, err_msg, override_timeout_sec)) return false;

        if (encrypted_) {
            Tag16 tag{};
            std::memcpy(tag.data(), buf.data() + frame_len, kAeadTagSize);
            if (!chacha20_poly1305_decrypt(rx_key_, make_counter_nonce(rx_seq_++),
                                           len_hdr, kFrameLenSize,
                                           buf.data(), frame_len, tag, buf.data())) {
                out_auth_failed = true;
                err_msg = "AEAD authentication failed (corrupted or tampered frame)";
                return false;
            }
        }
        out_len = frame_len;
        return true;
    }

private:
    bool derive_keys(bool is_client, const Key32& my_priv, const Key32& my_pub,
                     const Key32& peer_pub, std::string& err_msg) {
        Key32 shared{};
        if (!x25519_shared_secret(my_priv, peer_pub, shared)) {
            err_msg = "Invalid peer X25519 public key (low-order point)";
            return false;
        }

        Sha256 transcript;
        if (is_client) {
            transcript.update(my_pub.data(), 32);
            transcript.update(peer_pub.data(), 32);
        } else {
            transcript.update(peer_pub.data(), 32);
            transcript.update(my_pub.data(), 32);
        }
        Sha256Digest salt = transcript.finalize();

        static constexpr char kInfo[] = "fileshare-v3-chacha20-poly1305";
        uint8_t okm[68] = {};
        hkdf_sha256(salt.data(), salt.size(),
                    shared.data(), shared.size(),
                    reinterpret_cast<const uint8_t*>(kInfo), sizeof(kInfo) - 1,
                    okm, sizeof(okm));

        Key32 c2s_key{}, s2c_key{};
        std::memcpy(c2s_key.data(), okm, 32);
        std::memcpy(s2c_key.data(), okm + 32, 32);

        if (is_client) {
            tx_key_ = c2s_key;
            rx_key_ = s2c_key;
        } else {
            tx_key_ = s2c_key;
            rx_key_ = c2s_key;
        }

        uint32_t sas_num = read_u32_be(okm + 64) % 1000000U;
        std::ostringstream oss;
        oss << std::setfill('0') << std::setw(3) << (sas_num / 1000U)
            << "-" << std::setw(3) << (sas_num % 1000U);
        sas_code_ = oss.str();
        return true;
    }

    IoSession& session_;
    bool encrypted_ = false;
    Key32 tx_key_{};
    Key32 rx_key_{};
    uint64_t tx_seq_ = 0;
    uint64_t rx_seq_ = 0;
    std::string sas_code_;
};

void print_progress(uint64_t current, uint64_t total, uint64_t session_bytes,
                    double elapsed_sec, bool quiet) {
    if (quiet) return;
    double pct = (total == 0) ? 100.0 : (static_cast<double>(current) / static_cast<double>(total) * 100.0);
    double speed_mib = (elapsed_sec > 1e-6)
                           ? (static_cast<double>(session_bytes) / (1024.0 * 1024.0) / elapsed_sec)
                           : 0.0;
    double eta_sec = (speed_mib > 1e-6 && total > current)
                         ? (static_cast<double>(total - current) / (1024.0 * 1024.0) / speed_mib)
                         : 0.0;
    std::cout << "\rProgress: [" << std::fixed << std::setprecision(1) << pct << "%] "
              << format_bytes(current) << " / " << format_bytes(total)
              << " | " << std::setprecision(2) << speed_mib << " MiB/s"
              << " | ETA: " << format_duration(eta_sec) << "   " << std::flush;
}

void print_json_stats(const TransferStats& s, const char* role) {
    std::cout << "{"
              << "\"role\":\"" << role << "\","
              << "\"success\":" << (s.success ? "true" : "false") << ","
              << "\"encrypted\":" << (s.encrypted ? "true" : "false") << ","
              << "\"sas\":\"" << s.sas_code << "\","
              << "\"handshake_ms\":" << std::fixed << std::setprecision(3) << s.handshake_ms << ","
              << "\"resumed\":" << (s.resumed ? "true" : "false") << ","
              << "\"already_complete\":" << (s.already_complete ? "true" : "false") << ","
              << "\"file_size\":" << s.file_size << ","
              << "\"resumed_offset\":" << s.resumed_offset << ","
              << "\"bytes_transferred\":" << s.bytes_transferred << ","
              << "\"duplicate_chunks_skipped\":" << s.duplicate_chunks_skipped << ","
              << "\"hash_seconds\":" << std::fixed << std::setprecision(4) << s.hash_seconds << ","
              << "\"transfer_seconds\":" << std::fixed << std::setprecision(4) << s.transfer_seconds << ","
              << "\"throughput_mib_s\":" << std::fixed << std::setprecision(2) << s.throughput_mib_s << ","
              << "\"sha256\":\"" << s.sha256_hex << "\","
              << "\"error\":\"" << s.error << "\""
              << "}\n";
}

const char* verify_status_str(VerifyStatus st) {
    switch (st) {
        case VerifyStatus::Ok: return "OK";
        case VerifyStatus::SizeMismatch: return "SIZE_MISMATCH";
        case VerifyStatus::HashMismatch: return "HASH_MISMATCH";
        case VerifyStatus::ChunkCrcError: return "CHUNK_CRC_ERROR";
        case VerifyStatus::IoError: return "IO_ERROR";
        case VerifyStatus::ProtocolError: return "PROTOCOL_ERROR";
        case VerifyStatus::Cancelled: return "CANCELLED";
        case VerifyStatus::AuthError: return "AUTH_ERROR";
    }
    return "UNKNOWN";
}

bool send_verify_result(SecureChannel& ch, IoSession& session,
                        VerifyStatus status, const Sha256Digest& digest) {
    if (!session.is_open()) return false;
    uint8_t msg[kVerifyResultSize] = {};
    msg[0] = static_cast<uint8_t>(MsgType::VerifyResult);
    msg[1] = static_cast<uint8_t>(status);
    std::memcpy(msg + 2, digest.data(), 32);
    std::string ignore_err;
    // Short 2-second timeout so sending an error reply can NEVER stall for 30s
    return ch.write_small_frame(msg, sizeof(msg), ignore_err, /*override_timeout_sec=*/2);
}

}  // namespace

TransferStats send_file(const SendOptions& opts) {
    TransferStats stats;

    fs::path file_path(opts.filepath);
    std::error_code fsec;
    if (!fs::exists(file_path, fsec) || !fs::is_regular_file(file_path, fsec)) {
        stats.error = "Input file does not exist or is not a regular file: " + opts.filepath;
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    if (opts.chunk_size < kMinChunkSize || opts.chunk_size > kMaxChunkSize) {
        stats.error = "Chunk size must be between 4 KiB and 16 MiB";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    uint64_t file_size = fs::file_size(file_path, fsec);
    if (fsec) {
        stats.error = "Failed to stat file: " + fsec.message();
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    stats.file_size = file_size;

    std::string raw_name = file_path.filename().string();
    auto clean_name_opt = sanitize_filename(raw_name);
    if (!clean_name_opt.has_value()) {
        stats.error = "Invalid filename: " + raw_name;
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    std::string filename = *clean_name_opt;
    stats.filename = filename;

    auto emit_progress = [&](const std::string& phase, uint64_t done, uint64_t sess_bytes,
                             double elapsed_sec, bool resumed = false, uint64_t r_off = 0) {
        if (!opts.on_progress) return;
        TransferProgress p;
        p.phase = phase;
        p.bytes_done = done;
        p.total_bytes = file_size;
        p.session_bytes = sess_bytes;
        p.speed_mib_s = (elapsed_sec > 1e-6)
                            ? (static_cast<double>(sess_bytes) / (1024.0 * 1024.0) / elapsed_sec)
                            : 0.0;
        p.eta_seconds = (p.speed_mib_s > 1e-6 && file_size > done)
                            ? (static_cast<double>(file_size - done) / (1024.0 * 1024.0) / p.speed_mib_s)
                            : 0.0;
        p.resumed = resumed;
        p.resumed_offset = r_off;
        p.encrypted = stats.encrypted;
        p.sas_code = stats.sas_code;
        opts.on_progress(p);
    };

    // 1. Pre-compute full-file SHA-256
    emit_progress("hashing", 0, 0, 0.0);
    if (!opts.quiet && !opts.json_stats) {
        std::cout << "Hashing " << filename << " (" << format_bytes(file_size) << ")..." << std::flush;
    }
    auto hash_start = Clock::now();
    Sha256Digest file_hash{};
    if (!Sha256::hash_file(file_path, file_hash)) {
        stats.error = "Failed to read file for SHA-256 calculation";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "\nError: " << stats.error << "\n";
        return stats;
    }
    stats.hash_seconds = std::chrono::duration<double>(Clock::now() - hash_start).count();
    stats.sha256_hex = Sha256::to_hex(file_hash);

    if (!opts.quiet && !opts.json_stats) {
        std::cout << " done (" << std::fixed << std::setprecision(2) << stats.hash_seconds
                  << "s, sha256=" << stats.sha256_hex.substr(0, 16) << "...)\n";
    }

    // 2. Resolve target & connect
    emit_progress("connecting", 0, 0, 0.0);
    IoSession session(opts.timeout_sec, opts.install_signal_handlers, opts.external_cancel);
    std::string iface_hint = opts.iface;
    if (iface_hint.empty() && opts.direct_mode) {
        if (auto eth = pick_direct_ethernet_interface()) {
            iface_hint = eth->name;
        }
    }

    std::vector<tcp::endpoint> endpoints;
    if (!resolve_target_endpoints(session.io(), opts.target_host, opts.port, iface_hint,
                                  endpoints, stats.error)) {
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    if (!opts.quiet && !opts.json_stats) {
        std::cout << "Connecting to " << opts.target_host << ":" << opts.port << "...\n";
    }

    if (!session.connect(endpoints, stats.error)) {
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    // 3. 1-RTT X25519 key exchange & ChaCha20-Poly1305 channel setup
    SecureChannel channel(session);
    if (!channel.handshake_client(opts.encrypt, stats.handshake_ms, stats.error)) {
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    stats.encrypted = channel.is_encrypted();
    stats.sas_code = channel.sas_code();

    if (!opts.quiet && !opts.json_stats) {
        if (stats.encrypted) {
            std::cout << "Encrypted channel ready (X25519 + ChaCha20-Poly1305, "
                      << std::fixed << std::setprecision(2) << stats.handshake_ms
                      << " ms, code: " << stats.sas_code << ")\n";
        } else {
            std::cout << "Encryption disabled (--no-encrypt)\n";
        }
    }

    // 4. Send HelloMeta (encrypted inside AEAD frame)
    std::vector<uint8_t> hello(kHelloMetaHeaderSize + filename.size());
    hello[0] = static_cast<uint8_t>(MsgType::HelloMeta);
    write_u64_be(hello.data() + 1, file_size);
    write_u32_be(hello.data() + 9, opts.chunk_size);
    std::memcpy(hello.data() + 13, file_hash.data(), 32);
    write_u16_be(hello.data() + 45, static_cast<uint16_t>(filename.size()));
    std::memcpy(hello.data() + 47, filename.data(), filename.size());

    if (!channel.write_small_frame(hello.data(), static_cast<uint32_t>(hello.size()), stats.error)) {
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    // 5. Wait for MetaResponse (uses generous accept_wait_sec so user has time to click Accept!)
    emit_progress("waiting_accept", 0, 0, 0.0);
    if (!opts.quiet && !opts.json_stats) {
        std::cout << "Waiting for receiver to accept...\n";
    }
    std::vector<uint8_t> resp_buf;
    uint32_t resp_len = 0;
    bool auth_fail = false;
    int wait_sec = std::max(opts.timeout_sec, opts.accept_wait_sec);
    if (!channel.read_frame(resp_buf, 64, resp_len, auth_fail, stats.error, wait_sec)) {
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    if (resp_len != kMetaResponseSize || resp_buf[0] != static_cast<uint8_t>(MsgType::MetaResponse)) {
        stats.error = "Unexpected response message from receiver";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    auto meta_status = static_cast<MetaStatus>(resp_buf[1]);
    uint64_t resume_offset = read_u64_be(resp_buf.data() + 2);

    if (meta_status == MetaStatus::AlreadyComplete) {
        stats.success = true;
        stats.already_complete = true;
        if (opts.json_stats) print_json_stats(stats, "sender");
        else if (!opts.quiet) std::cout << "Receiver already has an identical verified copy of " << filename << ".\n";
        session.close();
        return stats;
    }
    if (meta_status != MetaStatus::Accept) {
        stats.error = (meta_status == MetaStatus::Reject)
                          ? "Transfer rejected by receiver"
                          : "Receiver reported protocol error";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    if (resume_offset > file_size || (resume_offset % opts.chunk_size != 0 && resume_offset != file_size)) {
        stats.error = "Receiver requested invalid resume offset";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    stats.resumed = (resume_offset > 0);
    stats.resumed_offset = resume_offset;
    if (stats.resumed && !opts.quiet && !opts.json_stats) {
        std::cout << "Resuming transfer from " << format_bytes(resume_offset) << "\n";
    }

    // 6. Open file and stream chunks in-place (zero per-chunk allocations)
    std::ifstream infile(file_path, std::ios::binary);
    if (!infile) {
        stats.error = "Cannot open input file for reading";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    if (resume_offset > 0) {
        infile.seekg(static_cast<std::streamoff>(resume_offset), std::ios::beg);
        if (!infile) {
            stats.error = "Failed to seek to resume offset";
            if (opts.json_stats) print_json_stats(stats, "sender");
            else std::cerr << "Error: " << stats.error << "\n";
            return stats;
        }
    }

    std::vector<uint8_t> frame_buf(kFrameLenSize + kChunkHeaderSize + opts.chunk_size + kAeadTagSize);
    uint64_t chunk_index = resume_offset / opts.chunk_size;
    uint64_t total_sent_pos = resume_offset;
    uint64_t session_sent = 0;

    auto xfer_start = Clock::now();
    auto last_progress = xfer_start;

    while (total_sent_pos < file_size) {
        if (session.cancelled()) {
            stats.error = "Cancelled";
            break;
        }

        size_t to_read = static_cast<size_t>(std::min<uint64_t>(opts.chunk_size, file_size - total_sent_pos));
        uint8_t* hdr = frame_buf.data() + kFrameLenSize;
        uint8_t* payload_dst = hdr + kChunkHeaderSize;

        infile.read(reinterpret_cast<char*>(payload_dst), static_cast<std::streamsize>(to_read));
        std::streamsize got = infile.gcount();
        if (got <= 0) {
            stats.error = "Unexpected EOF while reading input file";
            break;
        }

        uint32_t data_len = static_cast<uint32_t>(got);
        uint32_t crc = channel.is_encrypted() ? 0U : crc32_compute(payload_dst, data_len);

        hdr[0] = static_cast<uint8_t>(MsgType::Chunk);
        write_u64_be(hdr + 1, chunk_index);
        write_u32_be(hdr + 9, data_len);
        write_u32_be(hdr + 13, crc);

        if (!channel.write_frame_inplace(frame_buf.data(), kChunkHeaderSize + data_len, stats.error)) {
            break;
        }

        chunk_index++;
        total_sent_pos += data_len;
        session_sent += data_len;

        auto now = Clock::now();
        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_progress).count() >= 100 ||
            total_sent_pos == file_size) {
            double elapsed = std::chrono::duration<double>(now - xfer_start).count();
            print_progress(total_sent_pos, file_size, session_sent, elapsed, opts.quiet || opts.json_stats);
            emit_progress("transferring", total_sent_pos, session_sent, elapsed, stats.resumed, resume_offset);
            last_progress = now;
        }
    }

    if (!stats.error.empty()) {
        session.close();
        if (!opts.quiet && !opts.json_stats) std::cout << "\n";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    // 7. Send FIN frame
    uint8_t fin_hdr[kChunkHeaderSize] = {};
    fin_hdr[0] = static_cast<uint8_t>(MsgType::Fin);
    write_u64_be(fin_hdr + 1, chunk_index);
    if (!channel.write_small_frame(fin_hdr, sizeof(fin_hdr), stats.error)) {
        session.close();
        if (!opts.quiet && !opts.json_stats) std::cout << "\n";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    // 8. Read VerifyResult from receiver
    emit_progress("verifying", file_size, session_sent,
                  std::chrono::duration<double>(Clock::now() - xfer_start).count(),
                  stats.resumed, resume_offset);
    uint32_t vlen = 0;
    if (!channel.read_frame(resp_buf, 128, vlen, auth_fail, stats.error)) {
        session.close();
        if (!opts.quiet && !opts.json_stats) std::cout << "\n";
        if (opts.json_stats) print_json_stats(stats, "sender");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    double elapsed = std::chrono::duration<double>(Clock::now() - xfer_start).count();
    stats.bytes_transferred = session_sent;
    stats.transfer_seconds = elapsed;
    stats.throughput_mib_s = (elapsed > 1e-6)
                                 ? (static_cast<double>(session_sent) / (1024.0 * 1024.0) / elapsed)
                                 : 0.0;

    if (vlen != kVerifyResultSize || resp_buf[0] != static_cast<uint8_t>(MsgType::VerifyResult)) {
        stats.error = "Invalid verify frame from receiver";
    } else {
        auto vst = static_cast<VerifyStatus>(resp_buf[1]);
        Sha256Digest peer_digest{};
        std::memcpy(peer_digest.data(), resp_buf.data() + 2, 32);
        if (vst != VerifyStatus::Ok || peer_digest != file_hash) {
            stats.error = std::string("Receiver verification failed: ") + verify_status_str(vst);
        } else {
            stats.success = true;
        }
    }

    session.close();

    if (opts.json_stats) {
        print_json_stats(stats, "sender");
    } else if (!opts.quiet) {
        std::cout << "\n";
        if (stats.success) {
            std::cout << "Transfer complete & SHA-256 verified (" << stats.sha256_hex.substr(0, 16) << "...)\n"
                      << "Transferred: " << format_bytes(stats.bytes_transferred)
                      << " in " << std::fixed << std::setprecision(2) << stats.transfer_seconds << "s"
                      << " (" << stats.throughput_mib_s << " MiB/s)\n";
        } else {
            std::cerr << "Error: " << stats.error << "\n";
        }
    }
    return stats;
}

TransferStats receive_file(const ReceiveOptions& opts) {
    TransferStats stats;

    fs::path save_dir(opts.save_dir);
    std::error_code fsec;
    if (!fs::exists(save_dir, fsec)) {
        if (!fs::create_directories(save_dir, fsec)) {
            stats.error = "Cannot create save directory '" + opts.save_dir + "': " + fsec.message();
            if (opts.json_stats) print_json_stats(stats, "receiver");
            else std::cerr << "Error: " << stats.error << "\n";
            return stats;
        }
    } else if (!fs::is_directory(save_dir, fsec)) {
        stats.error = "Save path is not a directory: " + opts.save_dir;
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    IoSession session(opts.timeout_sec, opts.install_signal_handlers, opts.external_cancel);
    tcp::acceptor acceptor(session.io());
    asio::error_code ec;

    std::string chosen_iface = opts.iface;
    if (chosen_iface.empty() && opts.direct_mode) {
        if (auto eth = pick_direct_ethernet_interface()) {
            chosen_iface = eth->name;
        } else {
            stats.error = "No active wired Ethernet interface found for --direct mode";
            if (opts.json_stats) print_json_stats(stats, "receiver");
            else std::cerr << "Error: " << stats.error << "\n";
            return stats;
        }
    }

    tcp::endpoint bind_ep = tcp::endpoint(tcp::v6(), opts.port);
    bool bind_dual_stack = true;
    std::string listen_desc = "0.0.0.0 & [::]:" + std::to_string(opts.port);

    if (!chosen_iface.empty()) {
        auto ifinfo = find_interface(chosen_iface);
        if (!ifinfo.has_value()) {
            stats.error = "Interface not found: " + chosen_iface;
            if (opts.json_stats) print_json_stats(stats, "receiver");
            else std::cerr << "Error: " << stats.error << "\n";
            return stats;
        }
        if (ifinfo->ipv6_link_local.empty() && ifinfo->ipv4.empty()) {
            stats.error = "Interface '" + chosen_iface + "' has no IPv4 or IPv6 link-local address";
            if (opts.json_stats) print_json_stats(stats, "receiver");
            else std::cerr << "Error: " << stats.error << "\n";
            return stats;
        }
        listen_desc = chosen_iface + " (port " + std::to_string(opts.port) + ")";
    }

    acceptor.open(bind_ep.protocol(), ec);
    if (ec && bind_dual_stack) {
        ec.clear();
        bind_ep = tcp::endpoint(tcp::v4(), opts.port);
        bind_dual_stack = false;
        listen_desc = "0.0.0.0:" + std::to_string(opts.port);
        acceptor.open(tcp::v4(), ec);
    }
    if (ec) {
        stats.error = "Failed to open listening socket: " + ec.message();
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    acceptor.set_option(tcp::acceptor::reuse_address(true), ec);
    if (bind_dual_stack) {
        acceptor.set_option(asio::ip::v6_only(false), ec);
    }
    // Best-effort bind to specific NIC when --iface / --direct is set (works unprivileged on Linux 5.7+)
    if (!chosen_iface.empty()) {
        ::setsockopt(acceptor.native_handle(), SOL_SOCKET, SO_BINDTODEVICE,
                     chosen_iface.c_str(), static_cast<socklen_t>(chosen_iface.size() + 1));
    }
    for (int attempt = 0; attempt < 12; ++attempt) {
        acceptor.bind(bind_ep, ec);
        if (!ec || ec.value() != EADDRNOTAVAIL) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    if (ec) {
        stats.error = "Failed to bind " + listen_desc + ": " + ec.message();
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    acceptor.listen(asio::socket_base::max_listen_connections, ec);
    if (ec) {
        stats.error = "Failed to listen: " + ec.message();
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    std::unique_ptr<DiscoveryBeacon> beacon;
    if (opts.enable_beacon) {
        bool beacon_v4 = bind_dual_stack || bind_ep.address().is_v4();
        bool beacon_v6 = bind_dual_stack || bind_ep.address().is_v6();
        beacon = std::make_unique<DiscoveryBeacon>(opts.port, opts.udp_port, chosen_iface,
                                                   opts.direct_mode, beacon_v4, beacon_v6);
        beacon->start();
    }

    if (!opts.quiet && !opts.json_stats) {
        std::cout << "Listening on " << listen_desc << " (saving to " << save_dir.string() << ")";
        if (opts.enable_beacon) {
            std::cout << " [discovery UDP " << opts.udp_port << "]";
        }
        std::cout << "\nWaiting for sender... (Ctrl+C to quit)\n";
    }

    if (opts.on_progress) {
        TransferProgress p;
        p.phase = "listening";
        opts.on_progress(p);
    }
    bool accepted = session.accept(acceptor, opts.accept_timeout_sec, stats.error);
    if (beacon) beacon->stop();
    acceptor.close(ec);

    if (!accepted) {
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    // 1. 1-RTT X25519 handshake
    SecureChannel channel(session);
    if (!channel.handshake_server(opts.encrypt, stats.handshake_ms, stats.error)) {
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }
    stats.encrypted = channel.is_encrypted();
    stats.sas_code = channel.sas_code();

    // 2. Read HelloMeta frame
    std::vector<uint8_t> frame_buf;
    uint32_t meta_len = 0;
    bool auth_fail = false;
    if (!channel.read_frame(frame_buf, kHelloMetaHeaderSize + kMaxFilenameLen, meta_len, auth_fail, stats.error)) {
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    if (meta_len < kHelloMetaHeaderSize || frame_buf[0] != static_cast<uint8_t>(MsgType::HelloMeta)) {
        stats.error = "Invalid HelloMeta frame";
        uint8_t resp[kMetaResponseSize] = {static_cast<uint8_t>(MsgType::MetaResponse),
                                           static_cast<uint8_t>(MetaStatus::ProtocolError)};
        std::string ignore;
        channel.write_small_frame(resp, sizeof(resp), ignore, 2);
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    uint64_t file_size = read_u64_be(frame_buf.data() + 1);
    uint32_t chunk_size = read_u32_be(frame_buf.data() + 9);
    Sha256Digest expected_sha256{};
    std::memcpy(expected_sha256.data(), frame_buf.data() + 13, 32);
    uint16_t fn_len = read_u16_be(frame_buf.data() + 45);

    stats.file_size = file_size;
    stats.sha256_hex = Sha256::to_hex(expected_sha256);

    if (fn_len == 0 || fn_len > kMaxFilenameLen ||
        meta_len != kHelloMetaHeaderSize + fn_len ||
        chunk_size < kMinChunkSize || chunk_size > kMaxChunkSize) {
        stats.error = "Rejected metadata: invalid filename length or chunk size";
        uint8_t resp[kMetaResponseSize] = {static_cast<uint8_t>(MsgType::MetaResponse),
                                           static_cast<uint8_t>(MetaStatus::ProtocolError)};
        std::string ignore;
        channel.write_small_frame(resp, sizeof(resp), ignore, 2);
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    std::string raw_filename(reinterpret_cast<const char*>(frame_buf.data() + kHelloMetaHeaderSize), fn_len);
    auto clean_name_opt = sanitize_filename(raw_filename);
    if (!clean_name_opt.has_value()) {
        stats.error = "Rejected unsafe filename (possible path traversal): " + raw_filename;
        uint8_t resp[kMetaResponseSize] = {static_cast<uint8_t>(MsgType::MetaResponse),
                                           static_cast<uint8_t>(MetaStatus::ProtocolError)};
        std::string ignore;
        channel.write_small_frame(resp, sizeof(resp), ignore, 2);
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    std::string filename = *clean_name_opt;
    stats.filename = filename;
    fs::path final_path = save_dir / filename;
    stats.saved_path = final_path.string();
    fs::path part_path = save_dir / (filename + ".part");
    fs::path meta_path = save_dir / (filename + ".part.meta");

    auto emit_rx_progress = [&](const std::string& phase, uint64_t done, uint64_t sess_bytes,
                                double elapsed_sec, bool resumed = false, uint64_t r_off = 0) {
        if (!opts.on_progress) return;
        TransferProgress p;
        p.phase = phase;
        p.bytes_done = done;
        p.total_bytes = file_size;
        p.session_bytes = sess_bytes;
        p.speed_mib_s = (elapsed_sec > 1e-6)
                            ? (static_cast<double>(sess_bytes) / (1024.0 * 1024.0) / elapsed_sec)
                            : 0.0;
        p.eta_seconds = (p.speed_mib_s > 1e-6 && file_size > done)
                            ? (static_cast<double>(file_size - done) / (1024.0 * 1024.0) / p.speed_mib_s)
                            : 0.0;
        p.resumed = resumed;
        p.resumed_offset = r_off;
        p.encrypted = stats.encrypted;
        p.sas_code = stats.sas_code;
        opts.on_progress(p);
    };

    if (!opts.quiet && !opts.json_stats) {
        std::cout << "Incoming file: " << filename << " (" << format_bytes(file_size)
                  << ", sha256=" << stats.sha256_hex.substr(0, 16) << "...)";
        if (stats.encrypted) {
            std::cout << " [Encrypted • code: " << stats.sas_code << "]";
        }
        std::cout << "\n";
    }

    // 3. Accept / Reject prompt
    bool user_accepted = opts.auto_accept;
    if (!user_accepted && opts.on_accept_prompt) {
        emit_rx_progress("waiting_accept", 0, 0, 0.0);
        user_accepted = opts.on_accept_prompt(filename, file_size, stats.sha256_hex, stats.sas_code);
    } else if (!user_accepted) {
        while (true) {
            std::cout << "Accept file? [y/n]: " << std::flush;
            std::string ans;
            if (!std::getline(std::cin, ans)) {
                user_accepted = false;
                break;
            }
            if (ans == "y" || ans == "Y") {
                user_accepted = true;
                break;
            }
            if (ans == "n" || ans == "N") {
                user_accepted = false;
                break;
            }
            std::cout << "Please enter 'y' or 'n'.\n";
        }
    }

    if (!user_accepted) {
        uint8_t resp[kMetaResponseSize] = {static_cast<uint8_t>(MsgType::MetaResponse),
                                           static_cast<uint8_t>(MetaStatus::Reject)};
        std::string ignore;
        channel.write_small_frame(resp, sizeof(resp), ignore, 2);
        stats.error = "Transfer rejected by user";
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cout << "Transfer rejected.\n";
        return stats;
    }

    // 4. Check if final file is already identical (always safe idempotent skip)
    if (fs::exists(final_path, fsec) && fs::is_regular_file(final_path, fsec)) {
        if (fs::file_size(final_path, fsec) == file_size) {
            Sha256Digest existing_hash{};
            if (Sha256::hash_file(final_path, existing_hash) && existing_hash == expected_sha256) {
                uint8_t resp[kMetaResponseSize] = {static_cast<uint8_t>(MsgType::MetaResponse),
                                                   static_cast<uint8_t>(MetaStatus::AlreadyComplete)};
                write_u64_be(resp + 2, file_size);
                channel.write_small_frame(resp, sizeof(resp), stats.error, 5);
                stats.success = true;
                stats.already_complete = true;
                session.close();
                if (opts.json_stats) print_json_stats(stats, "receiver");
                else if (!opts.quiet) std::cout << "File already exists with matching SHA-256; skipped.\n";
                return stats;
            }
        }
    }

    // 5. Determine resume offset if keep_partial (--resume) is enabled and valid .part exists
    uint64_t resume_offset = 0;
    Sha256 running_hash;

    if (opts.keep_partial && fs::exists(part_path, fsec) && fs::exists(meta_path, fsec)) {
        PartMeta pm{};
        if (read_part_meta(meta_path, pm) &&
            pm.sha256 == expected_sha256 &&
            pm.file_size == file_size &&
            pm.chunk_size == chunk_size) {
            uint64_t actual_part_size = fs::file_size(part_path, fsec);
            if (!fsec) {
                uint64_t usable = std::min<uint64_t>(actual_part_size, pm.verified_bytes);
                if (usable < file_size) {
                    usable = (usable / chunk_size) * chunk_size;
                } else {
                    usable = file_size;
                }

                if (actual_part_size > usable) {
                    fs::resize_file(part_path, usable, fsec);
                }

                std::ifstream pin(part_path, std::ios::binary);
                std::vector<char> rbuf(512 * 1024);
                uint64_t rem = usable;
                bool ok = pin.good();
                while (ok && rem > 0) {
                    size_t n = static_cast<size_t>(std::min<uint64_t>(rbuf.size(), rem));
                    pin.read(rbuf.data(), static_cast<std::streamsize>(n));
                    std::streamsize got = pin.gcount();
                    if (got <= 0) {
                        ok = false;
                        break;
                    }
                    running_hash.update(rbuf.data(), static_cast<size_t>(got));
                    rem -= static_cast<uint64_t>(got);
                }
                if (ok && rem == 0) {
                    resume_offset = usable;
                } else {
                    running_hash = Sha256();
                    resume_offset = 0;
                }
            }
        }
    }

    stats.resumed = (resume_offset > 0);
    stats.resumed_offset = resume_offset;

    std::ofstream outfile;
    if (resume_offset > 0) {
        outfile.open(part_path, std::ios::binary | std::ios::in | std::ios::out);
        if (outfile) {
            outfile.seekp(static_cast<std::streamoff>(resume_offset), std::ios::beg);
        }
    } else {
        outfile.open(part_path, std::ios::binary | std::ios::trunc);
    }

    if (!outfile) {
        stats.error = "Failed to open temporary file for writing: " + part_path.string();
        uint8_t resp[kMetaResponseSize] = {static_cast<uint8_t>(MsgType::MetaResponse),
                                           static_cast<uint8_t>(MetaStatus::Reject)};
        std::string ignore;
        channel.write_small_frame(resp, sizeof(resp), ignore, 2);
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    PartMeta current_meta{expected_sha256, file_size, chunk_size, resume_offset};
    if (opts.keep_partial) {
        write_part_meta(meta_path, current_meta);
    }

    uint8_t resp[kMetaResponseSize] = {};
    resp[0] = static_cast<uint8_t>(MsgType::MetaResponse);
    resp[1] = static_cast<uint8_t>(MetaStatus::Accept);
    write_u64_be(resp + 2, resume_offset);
    if (!channel.write_small_frame(resp, sizeof(resp), stats.error)) {
        outfile.close();
        if (!opts.keep_partial) {
            fs::remove(part_path, fsec);
            fs::remove(meta_path, fsec);
        }
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    if (stats.resumed && !opts.quiet && !opts.json_stats) {
        std::cout << "Resuming from " << format_bytes(resume_offset) << "\n";
    }

    // 6. Receive chunks into single reusable buffer
    uint32_t max_chunk_frame = kChunkHeaderSize + chunk_size;
    frame_buf.resize(max_chunk_frame + kAeadTagSize);

    uint64_t expected_chunk_index = resume_offset / chunk_size;
    uint64_t bytes_on_disk = resume_offset;
    uint64_t session_received = 0;
    uint64_t bytes_since_checkpoint = 0;

    auto xfer_start = Clock::now();
    auto last_progress = xfer_start;
    VerifyStatus fail_status = VerifyStatus::Ok;

    while (true) {
        if (session.cancelled()) {
            stats.error = "Cancelled";
            fail_status = VerifyStatus::Cancelled;
            break;
        }

        uint32_t flen = 0;
        if (!channel.read_frame(frame_buf, max_chunk_frame, flen, auth_fail, stats.error)) {
            if (session.cancelled()) {
                fail_status = VerifyStatus::Cancelled;
            } else {
                fail_status = auth_fail ? VerifyStatus::AuthError : VerifyStatus::ProtocolError;
            }
            break;
        }

        if (flen < kChunkHeaderSize) {
            stats.error = "Truncated chunk frame";
            fail_status = VerifyStatus::ProtocolError;
            break;
        }

        auto msg_type = static_cast<MsgType>(frame_buf[0]);
        uint64_t chunk_index = read_u64_be(frame_buf.data() + 1);
        uint32_t data_len = read_u32_be(frame_buf.data() + 9);
        uint32_t expected_crc = read_u32_be(frame_buf.data() + 13);

        if (msg_type == MsgType::Fin) {
            break;
        }
        if (msg_type != MsgType::Chunk) {
            stats.error = "Unexpected frame type during transfer";
            fail_status = VerifyStatus::ProtocolError;
            break;
        }
        if (data_len == 0 || data_len > chunk_size || flen != kChunkHeaderSize + data_len) {
            stats.error = "Invalid chunk length: " + std::to_string(data_len);
            fail_status = VerifyStatus::ProtocolError;
            break;
        }

        const uint8_t* payload = frame_buf.data() + kChunkHeaderSize;

        if (!channel.is_encrypted()) {
            uint32_t actual_crc = crc32_compute(payload, data_len);
            if (actual_crc != expected_crc) {
                stats.error = "CRC32 mismatch on chunk " + std::to_string(chunk_index);
                fail_status = VerifyStatus::ChunkCrcError;
                break;
            }
        }

        if (chunk_index < expected_chunk_index) {
            stats.duplicate_chunks_skipped++;
            continue;
        }
        if (chunk_index > expected_chunk_index) {
            stats.error = "Out-of-order chunk: expected " + std::to_string(expected_chunk_index) +
                          ", got " + std::to_string(chunk_index);
            fail_status = VerifyStatus::ProtocolError;
            break;
        }
        if (bytes_on_disk + data_len > file_size) {
            stats.error = "Received data exceeds declared file size";
            fail_status = VerifyStatus::SizeMismatch;
            break;
        }

        outfile.write(reinterpret_cast<const char*>(payload), static_cast<std::streamsize>(data_len));
        if (!outfile) {
            stats.error = "Disk write error (check free space / permissions)";
            fail_status = VerifyStatus::IoError;
            break;
        }

        running_hash.update(payload, data_len);
        expected_chunk_index++;
        bytes_on_disk += data_len;
        session_received += data_len;
        bytes_since_checkpoint += data_len;

        if (opts.keep_partial && bytes_since_checkpoint >= kCheckpointIntervalBytes) {
            outfile.flush();
            current_meta.verified_bytes = bytes_on_disk;
            write_part_meta(meta_path, current_meta);
            bytes_since_checkpoint = 0;
        }

        auto now = Clock::now();
        if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_progress).count() >= 100 ||
            bytes_on_disk == file_size) {
            double elapsed = std::chrono::duration<double>(now - xfer_start).count();
            print_progress(bytes_on_disk, file_size, session_received, elapsed, opts.quiet || opts.json_stats);
            emit_rx_progress("transferring", bytes_on_disk, session_received, elapsed, stats.resumed, resume_offset);
            last_progress = now;
        }
    }

    outfile.flush();
    bool flush_ok = outfile.good();
    outfile.close();

    if (fail_status != VerifyStatus::Ok) {
        // Delete incomplete files cleanly unless --resume (keep_partial) was explicitly requested
        // AND the failure wasn't a user cancel or cryptographic corruption.
        bool should_keep = opts.keep_partial &&
                           fail_status != VerifyStatus::Cancelled &&
                           fail_status != VerifyStatus::AuthError &&
                           fail_status != VerifyStatus::ChunkCrcError &&
                           fail_status != VerifyStatus::HashMismatch;
        if (should_keep) {
            current_meta.verified_bytes = bytes_on_disk;
            write_part_meta(meta_path, current_meta);
        } else {
            fs::remove(part_path, fsec);
            fs::remove(meta_path, fsec);
        }

        // Only send error reply if the socket is still alive (never block on a timed-out socket!)
        if (session.is_open() && fail_status != VerifyStatus::Cancelled) {
            Sha256Digest zero_hash{};
            send_verify_result(channel, session, fail_status, zero_hash);
        }
        session.close();
        if (!opts.quiet && !opts.json_stats) std::cout << "\n";
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "Error: " << stats.error << "\n";
        return stats;
    }

    if (!flush_ok) {
        stats.error = "Failed to flush output file to disk";
        fs::remove(part_path, fsec);
        fs::remove(meta_path, fsec);
        Sha256Digest zero_hash{};
        send_verify_result(channel, session, VerifyStatus::IoError, zero_hash);
        session.close();
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "\nError: " << stats.error << "\n";
        return stats;
    }

    // 7. Full-file size & SHA-256 verification
    emit_rx_progress("verifying", bytes_on_disk, session_received,
                     std::chrono::duration<double>(Clock::now() - xfer_start).count(),
                     stats.resumed, resume_offset);
    Sha256Digest actual_hash = running_hash.finalize();
    if (bytes_on_disk != file_size) {
        stats.error = "Size mismatch: expected " + std::to_string(file_size) +
                      " bytes, received " + std::to_string(bytes_on_disk);
        if (opts.keep_partial) {
            current_meta.verified_bytes = bytes_on_disk;
            write_part_meta(meta_path, current_meta);
        } else {
            fs::remove(part_path, fsec);
            fs::remove(meta_path, fsec);
        }
        send_verify_result(channel, session, VerifyStatus::SizeMismatch, actual_hash);
        session.close();
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "\nError: " << stats.error << "\n";
        return stats;
    }

    if (actual_hash != expected_sha256) {
        stats.error = "Full-file SHA-256 mismatch (expected " + stats.sha256_hex +
                      ", got " + Sha256::to_hex(actual_hash) + ")";
        fs::remove(part_path, fsec);
        fs::remove(meta_path, fsec);
        send_verify_result(channel, session, VerifyStatus::HashMismatch, actual_hash);
        session.close();
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "\nError: " << stats.error << "\n";
        return stats;
    }

    // 8. Atomic rename .part -> final_path
    fs::rename(part_path, final_path, fsec);
    if (fsec) {
        stats.error = "Failed to finalize file: " + fsec.message();
        fs::remove(part_path, fsec);
        fs::remove(meta_path, fsec);
        send_verify_result(channel, session, VerifyStatus::IoError, actual_hash);
        session.close();
        if (opts.json_stats) print_json_stats(stats, "receiver");
        else std::cerr << "\nError: " << stats.error << "\n";
        return stats;
    }
    fs::remove(meta_path, fsec);

    send_verify_result(channel, session, VerifyStatus::Ok, actual_hash);
    session.close();

    double elapsed = std::chrono::duration<double>(Clock::now() - xfer_start).count();
    stats.success = true;
    stats.bytes_transferred = session_received;
    stats.transfer_seconds = elapsed;
    stats.throughput_mib_s = (elapsed > 1e-6)
                                 ? (static_cast<double>(session_received) / (1024.0 * 1024.0) / elapsed)
                                 : 0.0;

    if (opts.json_stats) {
        print_json_stats(stats, "receiver");
    } else if (!opts.quiet) {
        std::cout << "\nSaved & SHA-256 verified: " << final_path.string() << "\n"
                  << "Received: " << format_bytes(stats.bytes_transferred)
                  << " in " << std::fixed << std::setprecision(2) << stats.transfer_seconds << "s"
                  << " (" << stats.throughput_mib_s << " MiB/s)";
        if (stats.duplicate_chunks_skipped > 0) {
            std::cout << " [skipped " << stats.duplicate_chunks_skipped << " duplicate chunks]";
        }
        std::cout << "\n";
    }
    return stats;
}

}  // namespace fileshare
