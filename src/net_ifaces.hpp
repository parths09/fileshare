#pragma once

#include <asio.hpp>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace fileshare {

struct NetInterface {
    std::string name;
    unsigned int index = 0;
    bool is_up = false;
    bool is_running = false;
    bool is_loopback = false;
    bool is_wireless = false;
    int speed_mbps = -1;  // -1 if unknown
    std::string ipv4;
    std::string ipv4_broadcast;
    std::string ipv6_link_local;  // without %scope
};

std::vector<NetInterface> list_interfaces();
std::optional<NetInterface> find_interface(const std::string& name);
std::optional<NetInterface> pick_direct_ethernet_interface();

// Returns human-readable interface summary table.
std::string format_interfaces_table(const std::vector<NetInterface>& ifaces);

// Resolves numeric IPv4/IPv6 (including scoped fe80::...%eth0) or hostname.
bool resolve_target_endpoints(asio::io_context& io,
                              const std::string& host,
                              uint16_t port,
                              const std::string& iface_hint,
                              std::vector<asio::ip::tcp::endpoint>& out_endpoints,
                              std::string& err_msg);

}  // namespace fileshare
