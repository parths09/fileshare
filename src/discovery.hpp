#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "protocol.hpp"

namespace fileshare {

struct Peer {
    std::string address;     // IPv4 or scoped IPv6 (e.g. fe80::...%eth0)
    std::string hostname;
    std::string interface;   // Interface name if known
    uint16_t tcp_port = kDefaultTcpPort;
    bool is_ipv6 = false;
};

class DiscoveryBeacon {
public:
    DiscoveryBeacon(uint16_t tcp_port,
                    uint16_t udp_port = kDefaultUdpPort,
                    std::string iface_name = "",
                    bool direct_mode = false,
                    bool enable_ipv4 = true,
                    bool enable_ipv6 = true);
    ~DiscoveryBeacon();

    void start();
    void stop();

private:
    void run();

    uint16_t tcp_port_;
    uint16_t udp_port_;
    std::string iface_name_;
    bool direct_mode_;
    bool enable_ipv4_;
    bool enable_ipv6_;
    std::atomic<bool> stop_requested_{false};
    std::thread thread_;
};

// Non-blocking async peer discovery guaranteed to return after timeout_ms.
// Supports both IPv4 LAN broadcast and IPv6 link-local multicast (direct Ethernet cable).
std::vector<Peer> discover_peers(int timeout_ms = 3000,
                                 const std::string& iface_name = "",
                                 bool direct_mode = false,
                                 uint16_t udp_port = kDefaultUdpPort);

}  // namespace fileshare
