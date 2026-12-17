#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "discovery.hpp"
#include "net_ifaces.hpp"
#include "protocol.hpp"
#include "transfer.hpp"
#include "utils.hpp"

using namespace fileshare;

namespace {

constexpr const char* kVersion = "2.1.0";

void print_help() {
    std::cout
        << "fileshare v" << kVersion << " — Encrypted, verified, resumable LAN & direct-Ethernet file transfer\n\n"
        << "Usage:\n"
        << "  fileshare send <file> [options]        Send a file (auto-discovers peers if --to is omitted)\n"
        << "  fileshare receive <dir> [options]      Receive a file into <dir>\n"
        << "  fileshare discover [options]           Discover active receivers on LAN or direct Ethernet\n"
        << "  fileshare interfaces                   List network interfaces (IPv4 & IPv6 link-local)\n"
        << "  fileshare                              Launch interactive menu\n\n"
        << "Send Options:\n"
        << "  --to <ip|host>         Receiver IPv4, IPv6 (e.g. fe80::...%eth0), or hostname\n"
        << "  --port <port>          TCP port (default: " << kDefaultTcpPort << ")\n"
        << "  --iface <nic>          Bind/prefer specific interface (e.g. eth0, enp3s0)\n"
        << "  --direct               Direct Ethernet cable mode (auto-picks wired NIC + IPv6 link-local)\n"
        << "  --no-encrypt           Disable X25519 + ChaCha20-Poly1305 encryption (plaintext mode)\n"
        << "  --chunk-size <KiB>     Chunk size in KiB (4..16384, default: " << (kDefaultChunkSize / 1024) << ")\n"
        << "  --timeout <sec>        I/O timeout in seconds (default: " << kDefaultTimeoutSec << ")\n"
        << "  --discover-ms <ms>     Peer discovery timeout in ms (default: 3000)\n"
        << "  --quiet                Suppress progress output\n"
        << "  --json                 Print transfer metrics as JSON\n\n"
        << "Receive Options:\n"
        << "  --port <port>          TCP port to listen on (default: " << kDefaultTcpPort << ")\n"
        << "  --udp-port <port>      UDP discovery beacon port (default: " << kDefaultUdpPort << ")\n"
        << "  --iface <nic>          Bind listener & beacon to specific interface\n"
        << "  --direct               Direct Ethernet cable mode (auto-picks wired NIC + IPv6 link-local)\n"
        << "  --yes, -y              Auto-accept incoming file without prompt\n"
        << "  --no-encrypt           Disable X25519 + ChaCha20-Poly1305 encryption (plaintext mode)\n"
        << "  --resume               Keep .part checkpoint on network drop to resume on retry\n"
        << "  --no-resume            Delete incomplete .part files on any failure (default)\n"
        << "  --no-beacon            Disable UDP peer discovery beacon\n"
        << "  --timeout <sec>        I/O timeout in seconds (default: " << kDefaultTimeoutSec << ")\n"
        << "  --accept-timeout <sec> Stop waiting for a sender after <sec> seconds (default: 0 = forever)\n"
        << "  --quiet                Suppress progress output\n"
        << "  --json                 Print transfer metrics as JSON\n\n"
        << "Examples:\n"
        << "  # Direct laptop-to-laptop Ethernet cable (zero IPv4/DHCP config needed):\n"
        << "  Receiver: fileshare receive ./downloads --direct\n"
        << "  Sender:   fileshare send ./dataset.tar --direct\n\n"
        << "  # Explicit IP transfer:\n"
        << "  Receiver: fileshare receive ./downloads --yes\n"
        << "  Sender:   fileshare send ./dataset.tar --to 192.168.1.42\n";
}

bool parse_int(const std::string& s, int& out) {
    try {
        size_t pos = 0;
        int val = std::stoi(s, &pos);
        if (pos != s.size()) return false;
        out = val;
        return true;
    } catch (...) {
        return false;
    }
}

int run_interactive() {
    std::cout << "fileshare v" << kVersion << "\n"
              << "[1] Send file\n"
              << "[2] Receive file\n"
              << "[3] List network interfaces\n"
              << "Select option: " << std::flush;
    std::string opt;
    if (!std::getline(std::cin, opt)) return 1;

    if (opt == "3") {
        std::cout << "\n" << format_interfaces_table(list_interfaces());
        return 0;
    }

    if (opt == "1") {
        std::cout << "Enter file path: " << std::flush;
        std::string filepath;
        if (!std::getline(std::cin, filepath)) return 1;
        filepath = strip_quotes(filepath);

        std::cout << "Direct Ethernet mode? [y/N]: " << std::flush;
        std::string direct_ans;
        std::getline(std::cin, direct_ans);
        bool direct = (direct_ans == "y" || direct_ans == "Y");

        std::vector<Peer> peers;
        while (true) {
            std::cout << "Discovering peers (3s)..." << std::flush;
            peers = discover_peers(3000, "", direct, kDefaultUdpPort);
            std::cout << " found " << peers.size() << ".\n";
            if (!peers.empty()) break;

            std::cout << "No peers found. [r]etry, enter [i]p manually, or [q]uit: " << std::flush;
            std::string choice;
            if (!std::getline(std::cin, choice) || choice == "q" || choice == "Q") return 1;
            if (choice == "i" || choice == "I") {
                std::cout << "Enter receiver IP: " << std::flush;
                std::string ip;
                if (!std::getline(std::cin, ip)) return 1;
                SendOptions sopts;
                sopts.filepath = filepath;
                sopts.target_host = strip_quotes(ip);
                sopts.direct_mode = direct;
                return send_file(sopts).success ? 0 : 1;
            }
        }

        for (size_t i = 0; i < peers.size(); ++i) {
            std::cout << "  [" << i << "] " << peers[i].hostname
                      << " (" << peers[i].address << ":" << peers[i].tcp_port << ")\n";
        }
        std::cout << "Select receiver index: " << std::flush;
        std::string idx_str;
        int idx = -1;
        if (!std::getline(std::cin, idx_str) || !parse_int(idx_str, idx) ||
            idx < 0 || static_cast<size_t>(idx) >= peers.size()) {
            std::cerr << "Invalid index.\n";
            return 1;
        }

        SendOptions sopts;
        sopts.filepath = filepath;
        sopts.target_host = peers[static_cast<size_t>(idx)].address;
        sopts.port = peers[static_cast<size_t>(idx)].tcp_port;
        sopts.direct_mode = direct;
        return send_file(sopts).success ? 0 : 1;
    }

    if (opt == "2") {
        std::cout << "Enter destination directory: " << std::flush;
        std::string dir;
        if (!std::getline(std::cin, dir)) return 1;
        dir = strip_quotes(dir);
        if (dir.empty()) {
            std::cerr << "Directory cannot be empty.\n";
            return 1;
        }

        std::cout << "Direct Ethernet mode? [y/N]: " << std::flush;
        std::string direct_ans;
        std::getline(std::cin, direct_ans);

        ReceiveOptions ropts;
        ropts.save_dir = dir;
        ropts.direct_mode = (direct_ans == "y" || direct_ans == "Y");
        return receive_file(ropts).success ? 0 : 1;
    }

    std::cerr << "Invalid option.\n";
    return 1;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc == 1) {
        return run_interactive();
    }

    std::string cmd = argv[1];
    if (cmd == "--help" || cmd == "-h") {
        print_help();
        return 0;
    }
    if (cmd == "--version" || cmd == "-v") {
        std::cout << "fileshare " << kVersion << "\n";
        return 0;
    }
    if (cmd == "interfaces") {
        std::cout << format_interfaces_table(list_interfaces());
        return 0;
    }

    if (cmd == "discover") {
        int timeout_ms = 3000;
        std::string iface;
        bool direct = false;
        uint16_t udp_port = kDefaultUdpPort;
        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--direct") {
                direct = true;
            } else if (arg == "--iface" && i + 1 < argc) {
                iface = argv[++i];
            } else if (arg == "--discover-ms" && i + 1 < argc) {
                if (!parse_int(argv[++i], timeout_ms) || timeout_ms <= 0) {
                    std::cerr << "Invalid --discover-ms\n";
                    return 1;
                }
            } else if (arg == "--udp-port" && i + 1 < argc) {
                int p = 0;
                if (!parse_int(argv[++i], p) || p <= 0 || p > 65535) {
                    std::cerr << "Invalid --udp-port\n";
                    return 1;
                }
                udp_port = static_cast<uint16_t>(p);
            } else {
                std::cerr << "Unknown option: " << arg << "\n";
                return 1;
            }
        }
        auto peers = discover_peers(timeout_ms, iface, direct, udp_port);
        if (peers.empty()) {
            std::cout << "No peers discovered.\n";
            return 0;
        }
        for (const auto& p : peers) {
            std::cout << p.hostname << "\t" << p.address << ":" << p.tcp_port << "\n";
        }
        return 0;
    }

    if (cmd == "send") {
        if (argc < 3) {
            std::cerr << "Usage: fileshare send <file> [--to <ip>] [options]\n";
            return 1;
        }
        SendOptions opts;
        int discover_ms = 3000;
        uint16_t udp_port = kDefaultUdpPort;
        std::vector<std::string> positional;

        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--to" && i + 1 < argc) {
                opts.target_host = argv[++i];
            } else if (arg == "--port" && i + 1 < argc) {
                int p = 0;
                if (!parse_int(argv[++i], p) || p <= 0 || p > 65535) {
                    std::cerr << "Invalid --port\n";
                    return 1;
                }
                opts.port = static_cast<uint16_t>(p);
            } else if (arg == "--udp-port" && i + 1 < argc) {
                int p = 0;
                if (!parse_int(argv[++i], p) || p <= 0 || p > 65535) {
                    std::cerr << "Invalid --udp-port\n";
                    return 1;
                }
                udp_port = static_cast<uint16_t>(p);
            } else if (arg == "--iface" && i + 1 < argc) {
                opts.iface = argv[++i];
            } else if (arg == "--direct") {
                opts.direct_mode = true;
            } else if (arg == "--no-encrypt") {
                opts.encrypt = false;
            } else if (arg == "--chunk-size" && i + 1 < argc) {
                int kib = 0;
                if (!parse_int(argv[++i], kib) || kib < 4 || kib > 16384) {
                    std::cerr << "Invalid --chunk-size (must be 4..16384 KiB)\n";
                    return 1;
                }
                opts.chunk_size = static_cast<uint32_t>(kib) * 1024U;
            } else if (arg == "--timeout" && i + 1 < argc) {
                if (!parse_int(argv[++i], opts.timeout_sec) || opts.timeout_sec <= 0) {
                    std::cerr << "Invalid --timeout\n";
                    return 1;
                }
            } else if (arg == "--discover-ms" && i + 1 < argc) {
                if (!parse_int(argv[++i], discover_ms) || discover_ms <= 0) {
                    std::cerr << "Invalid --discover-ms\n";
                    return 1;
                }
            } else if (arg == "--quiet" || arg == "-q") {
                opts.quiet = true;
            } else if (arg == "--json") {
                opts.json_stats = true;
            } else if (!arg.empty() && arg[0] == '-') {
                std::cerr << "Unknown option: " << arg << "\n";
                return 1;
            } else {
                positional.push_back(arg);
            }
        }

        // Backwards-compatible positional forms:
        //   fileshare send <file> --to <ip>
        //   fileshare send <ip> <file>   (legacy v1 syntax)
        if (positional.size() == 1) {
            opts.filepath = positional[0];
        } else if (positional.size() == 2 && opts.target_host.empty()) {
            opts.target_host = positional[0];
            opts.filepath = positional[1];
        } else {
            std::cerr << "Usage: fileshare send <file> [--to <ip>] [options]\n";
            return 1;
        }

        if (opts.target_host.empty()) {
            if (!opts.quiet && !opts.json_stats) {
                std::cout << "No --to specified; discovering peers (" << discover_ms << "ms)...\n";
            }
            auto peers = discover_peers(discover_ms, opts.iface, opts.direct_mode, udp_port);
            if (peers.empty()) {
                std::cerr << "No peers discovered. Specify --to <ip> or ensure receiver is running.\n";
                return 1;
            }
            if (peers.size() == 1) {
                opts.target_host = peers[0].address;
                opts.port = peers[0].tcp_port;
                if (!opts.quiet && !opts.json_stats) {
                    std::cout << "Auto-selected peer: " << peers[0].hostname
                              << " (" << opts.target_host << ":" << opts.port << ")\n";
                }
            } else {
                for (size_t i = 0; i < peers.size(); ++i) {
                    std::cout << "  [" << i << "] " << peers[i].hostname
                              << " (" << peers[i].address << ":" << peers[i].tcp_port << ")\n";
                }
                std::cout << "Select receiver index: " << std::flush;
                std::string idx_str;
                int idx = -1;
                if (!std::getline(std::cin, idx_str) || !parse_int(idx_str, idx) ||
                    idx < 0 || static_cast<size_t>(idx) >= peers.size()) {
                    std::cerr << "Invalid index.\n";
                    return 1;
                }
                opts.target_host = peers[static_cast<size_t>(idx)].address;
                opts.port = peers[static_cast<size_t>(idx)].tcp_port;
            }
        }

        return send_file(opts).success ? 0 : 1;
    }

    if (cmd == "receive") {
        if (argc < 3) {
            std::cerr << "Usage: fileshare receive <save_dir> [options]\n";
            return 1;
        }
        ReceiveOptions opts;
        std::vector<std::string> positional;

        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--port" && i + 1 < argc) {
                int p = 0;
                if (!parse_int(argv[++i], p) || p <= 0 || p > 65535) {
                    std::cerr << "Invalid --port\n";
                    return 1;
                }
                opts.port = static_cast<uint16_t>(p);
            } else if (arg == "--udp-port" && i + 1 < argc) {
                int p = 0;
                if (!parse_int(argv[++i], p) || p <= 0 || p > 65535) {
                    std::cerr << "Invalid --udp-port\n";
                    return 1;
                }
                opts.udp_port = static_cast<uint16_t>(p);
            } else if (arg == "--iface" && i + 1 < argc) {
                opts.iface = argv[++i];
            } else if (arg == "--direct") {
                opts.direct_mode = true;
            } else if (arg == "--yes" || arg == "-y") {
                opts.auto_accept = true;
            } else if (arg == "--no-encrypt") {
                opts.encrypt = false;
            } else if (arg == "--resume") {
                opts.keep_partial = true;
            } else if (arg == "--no-resume") {
                opts.keep_partial = false;
            } else if (arg == "--no-beacon") {
                opts.enable_beacon = false;
            } else if (arg == "--timeout" && i + 1 < argc) {
                if (!parse_int(argv[++i], opts.timeout_sec) || opts.timeout_sec <= 0) {
                    std::cerr << "Invalid --timeout\n";
                    return 1;
                }
            } else if (arg == "--accept-timeout" && i + 1 < argc) {
                if (!parse_int(argv[++i], opts.accept_timeout_sec) || opts.accept_timeout_sec < 0) {
                    std::cerr << "Invalid --accept-timeout\n";
                    return 1;
                }
            } else if (arg == "--quiet" || arg == "-q") {
                opts.quiet = true;
            } else if (arg == "--json") {
                opts.json_stats = true;
            } else if (!arg.empty() && arg[0] == '-') {
                std::cerr << "Unknown option: " << arg << "\n";
                return 1;
            } else {
                positional.push_back(arg);
            }
        }

        if (positional.size() != 1) {
            std::cerr << "Usage: fileshare receive <save_dir> [options]\n";
            return 1;
        }
        opts.save_dir = positional[0];
        return receive_file(opts).success ? 0 : 1;
    }

    std::cerr << "Unknown command: " << cmd << "\nTry 'fileshare --help'.\n";
    return 1;
}
