#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

#include "protocol.hpp"

namespace fileshare {

struct TransferProgress {
    std::string phase;  // "hashing", "connecting", "listening", "waiting_accept", "transferring", "verifying"
    uint64_t bytes_done = 0;
    uint64_t total_bytes = 0;
    uint64_t session_bytes = 0;
    double speed_mib_s = 0.0;
    double eta_seconds = 0.0;
    bool resumed = false;
    uint64_t resumed_offset = 0;
    bool encrypted = true;
    std::string sas_code;
};

using ProgressCallback = std::function<void(const TransferProgress&)>;
using AcceptCallback = std::function<bool(const std::string& filename, uint64_t file_size,
                                          const std::string& sha256_hex, const std::string& sas_code)>;

struct SendOptions {
    std::string filepath;
    std::string target_host;
    uint16_t port = kDefaultTcpPort;
    std::string iface;
    bool direct_mode = false;
    bool encrypt = true;
    uint32_t chunk_size = kDefaultChunkSize;
    int timeout_sec = kDefaultTimeoutSec;
    int accept_wait_sec = kDefaultAcceptWaitSec;  // Wait time for receiver user to accept prompt
    bool quiet = false;
    bool json_stats = false;
    bool install_signal_handlers = true;
    std::atomic<bool>* external_cancel = nullptr;
    ProgressCallback on_progress;
};

struct ReceiveOptions {
    std::string save_dir;
    uint16_t port = kDefaultTcpPort;
    uint16_t udp_port = kDefaultUdpPort;
    std::string iface;
    bool direct_mode = false;
    bool encrypt = true;
    int timeout_sec = kDefaultTimeoutSec;
    int accept_timeout_sec = 0;  // 0 = wait indefinitely until Ctrl+C / cancel
    bool auto_accept = false;
    bool keep_partial = false;   // false (default) = delete incomplete .part files on any failure/cancel
    bool enable_beacon = true;
    bool quiet = false;
    bool json_stats = false;
    bool install_signal_handlers = true;
    std::atomic<bool>* external_cancel = nullptr;
    ProgressCallback on_progress;
    AcceptCallback on_accept_prompt;
};

struct TransferStats {
    bool success = false;
    bool encrypted = false;
    bool resumed = false;
    bool already_complete = false;
    uint64_t file_size = 0;
    uint64_t resumed_offset = 0;
    uint64_t bytes_transferred = 0;
    uint64_t duplicate_chunks_skipped = 0;
    double handshake_ms = 0.0;
    double hash_seconds = 0.0;
    double transfer_seconds = 0.0;
    double throughput_mib_s = 0.0;
    std::string sas_code;
    std::string filename;
    std::string saved_path;
    std::string sha256_hex;
    std::string error;
};

TransferStats send_file(const SendOptions& opts);
TransferStats receive_file(const ReceiveOptions& opts);

}  // namespace fileshare
