#include "net_ifaces.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>

namespace fileshare {

namespace {

bool check_is_wireless(const std::string& ifname) {
    std::error_code ec;
    return std::filesystem::exists("/sys/class/net/" + ifname + "/wireless", ec);
}

int read_link_speed(const std::string& ifname) {
    std::ifstream in("/sys/class/net/" + ifname + "/speed");
    int speed = -1;
    if (in >> speed && speed > 0) return speed;
    return -1;
}

}  // namespace

std::vector<NetInterface> list_interfaces() {
    std::vector<NetInterface> result;
    struct ifaddrs* ifaddr = nullptr;
    if (::getifaddrs(&ifaddr) != 0 || !ifaddr) {
        return result;
    }

    std::map<std::string, NetInterface> by_name;

    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        std::string name(ifa->ifa_name);
        auto& info = by_name[name];
        if (info.name.empty()) {
            info.name = name;
            info.index = ::if_nametoindex(name.c_str());
            info.is_up = (ifa->ifa_flags & IFF_UP) != 0;
            info.is_running = (ifa->ifa_flags & IFF_RUNNING) != 0;
            info.is_loopback = (ifa->ifa_flags & IFF_LOOPBACK) != 0;
            info.is_wireless = check_is_wireless(name);
            info.speed_mbps = read_link_speed(name);
        }

        if (!ifa->ifa_addr) continue;

        if (ifa->ifa_addr->sa_family == AF_INET) {
            char buf[INET_ADDRSTRLEN] = {};
            auto* sin = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
            if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
                if (info.ipv4.empty()) info.ipv4 = buf;
            }
            if ((ifa->ifa_flags & IFF_BROADCAST) && ifa->ifa_ifu.ifu_broadaddr) {
                char bbuf[INET_ADDRSTRLEN] = {};
                auto* bsin = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_ifu.ifu_broadaddr);
                if (::inet_ntop(AF_INET, &bsin->sin_addr, bbuf, sizeof(bbuf))) {
                    if (info.ipv4_broadcast.empty()) info.ipv4_broadcast = bbuf;
                }
            }
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(ifa->ifa_addr);
            if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
                char buf[INET6_ADDRSTRLEN] = {};
                if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
                    if (info.ipv6_link_local.empty()) info.ipv6_link_local = buf;
                }
            }
        }
    }

    ::freeifaddrs(ifaddr);

    for (auto& kv : by_name) {
        result.push_back(std::move(kv.second));
    }
    return result;
}

std::optional<NetInterface> find_interface(const std::string& name) {
    for (const auto& iface : list_interfaces()) {
        if (iface.name == name) return iface;
    }
    return std::nullopt;
}

std::optional<NetInterface> pick_direct_ethernet_interface() {
    auto ifaces = list_interfaces();
    std::optional<NetInterface> best;
    for (const auto& iface : ifaces) {
        if (iface.is_loopback || iface.is_wireless) continue;
        if (!iface.is_up || !iface.is_running) continue;
        // Skip common virtual bridge/container interfaces if a physical NIC exists
        bool is_virtual = (iface.name.rfind("docker", 0) == 0 ||
                           iface.name.rfind("br-", 0) == 0 ||
                           iface.name.rfind("veth", 0) == 0 ||
                           iface.name.rfind("virbr", 0) == 0);
        if (iface.ipv6_link_local.empty() && iface.ipv4.empty()) continue;

        if (!best.has_value()) {
            if (!is_virtual) best = iface;
        } else if (!is_virtual && iface.speed_mbps > best->speed_mbps) {
            best = iface;
        }
    }
    if (best.has_value()) return best;

    // Fallback: allow virtual Ethernet interfaces (useful inside containers/veth test pairs!)
    for (const auto& iface : ifaces) {
        if (iface.is_loopback || iface.is_wireless) continue;
        if (!iface.is_up || !iface.is_running) continue;
        if (!iface.ipv6_link_local.empty() || !iface.ipv4.empty()) {
            return iface;
        }
    }
    return std::nullopt;
}

std::string format_interfaces_table(const std::vector<NetInterface>& ifaces) {
    std::ostringstream oss;
    oss << std::left
        << std::setw(16) << "INTERFACE"
        << std::setw(10) << "TYPE"
        << std::setw(10) << "STATE"
        << std::setw(10) << "SPEED"
        << std::setw(18) << "IPv4"
        << "IPv6 LINK-LOCAL\n";
    oss << std::string(90, '-') << "\n";

    for (const auto& iface : ifaces) {
        std::string type = iface.is_loopback ? "loopback" : (iface.is_wireless ? "wifi" : "ethernet");
        std::string state = (iface.is_up && iface.is_running) ? "UP" : (iface.is_up ? "NO-CARRIER" : "DOWN");
        std::string speed = iface.speed_mbps > 0 ? (std::to_string(iface.speed_mbps) + "Mb/s") : "-";
        std::string v4 = iface.ipv4.empty() ? "-" : iface.ipv4;
        std::string v6 = iface.ipv6_link_local.empty()
                             ? "-"
                             : (iface.ipv6_link_local + "%" + iface.name);

        oss << std::left
            << std::setw(16) << iface.name
            << std::setw(10) << type
            << std::setw(10) << state
            << std::setw(10) << speed
            << std::setw(18) << v4
            << v6 << "\n";
    }
    return oss.str();
}

bool resolve_target_endpoints(asio::io_context& io,
                              const std::string& host,
                              uint16_t port,
                              const std::string& iface_hint,
                              std::vector<asio::ip::tcp::endpoint>& out_endpoints,
                              std::string& err_msg) {
    out_endpoints.clear();

    // Strip optional brackets [fe80::1%eth0]
    std::string addr_str = host;
    if (addr_str.size() >= 2 && addr_str.front() == '[' && addr_str.back() == ']') {
        addr_str = addr_str.substr(1, addr_str.size() - 2);
    }

    // If user passed an unscoped IPv6 link-local address and --iface, append %iface
    if (addr_str.rfind("fe80:", 0) == 0 && addr_str.find('%') == std::string::npos && !iface_hint.empty()) {
        addr_str += "%" + iface_hint;
    }

    // Fast path: numeric IP address (works cleanly even in -static builds without NSS)
    asio::error_code ec;
    auto addr = asio::ip::make_address(addr_str, ec);
    if (!ec) {
        out_endpoints.emplace_back(addr, port);
        return true;
    }

    // Handle "localhost" directly so -static builds never need glibc NSS for loopback
    if (addr_str == "localhost") {
        out_endpoints.emplace_back(asio::ip::address_v4::loopback(), port);
        out_endpoints.emplace_back(asio::ip::address_v6::loopback(), port);
        return true;
    }

    // Fallback to DNS resolver
    asio::ip::tcp::resolver resolver(io);
    auto results = resolver.resolve(addr_str, std::to_string(port), ec);
    if (ec) {
        err_msg = "Failed to resolve '" + host + "': " + ec.message();
        return false;
    }
    for (const auto& entry : results) {
        out_endpoints.push_back(entry.endpoint());
    }
    if (out_endpoints.empty()) {
        err_msg = "No endpoints resolved for '" + host + "'";
        return false;
    }
    return true;
}

}  // namespace fileshare
