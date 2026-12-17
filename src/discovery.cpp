#include "discovery.hpp"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <asio.hpp>
#include <chrono>
#include <cstring>
#include <iostream>
#include <set>

#include "net_ifaces.hpp"
#include "utils.hpp"

namespace fileshare {

namespace {

std::array<uint8_t, kBeaconPacketSize> build_beacon_packet(uint16_t tcp_port,
                                                           const std::string& hostname) {
    std::array<uint8_t, kBeaconPacketSize> pkt{};
    std::memcpy(pkt.data(), kBeaconMagic, 4);
    pkt[4] = kProtocolVersion;
    pkt[5] = 0;  // flags
    write_u16_be(pkt.data() + 6, tcp_port);
    size_t hlen = std::min<size_t>(hostname.size(), 63);
    pkt[8] = static_cast<uint8_t>(hlen);
    std::memcpy(pkt.data() + 9, hostname.data(), hlen);
    return pkt;
}

bool parse_beacon_packet(const uint8_t* data, size_t len, uint16_t& out_port, std::string& out_host) {
    if (len < 10) return false;
    if (std::memcmp(data, kBeaconMagic, 4) != 0) return false;
    if (data[4] != kProtocolVersion) return false;
    out_port = read_u16_be(data + 6);
    uint8_t hlen = data[8];
    if (hlen > 63 || static_cast<size_t>(9 + hlen) > len) return false;
    out_host.assign(reinterpret_cast<const char*>(data + 9), hlen);
    return true;
}

void enable_reuse_port(int native_fd) {
    int opt = 1;
    ::setsockopt(native_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
    ::setsockopt(native_fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
}

}  // namespace

DiscoveryBeacon::DiscoveryBeacon(uint16_t tcp_port,
                                 uint16_t udp_port,
                                 std::string iface_name,
                                 bool direct_mode,
                                 bool enable_ipv4,
                                 bool enable_ipv6)
    : tcp_port_(tcp_port),
      udp_port_(udp_port),
      iface_name_(std::move(iface_name)),
      direct_mode_(direct_mode),
      enable_ipv4_(enable_ipv4),
      enable_ipv6_(enable_ipv6) {}

DiscoveryBeacon::~DiscoveryBeacon() {
    stop();
}

void DiscoveryBeacon::start() {
    stop_requested_ = false;
    thread_ = std::thread(&DiscoveryBeacon::run, this);
}

void DiscoveryBeacon::stop() {
    stop_requested_ = true;
    if (thread_.joinable()) {
        thread_.join();
    }
}

void DiscoveryBeacon::run() {
    asio::io_context io;
    auto pkt = build_beacon_packet(tcp_port_, get_hostname_safe());

    asio::error_code ec;
    asio::ip::udp::socket v4_sock(io);
    bool v4_ready = false;
    if (enable_ipv4_) {
        v4_sock.open(asio::ip::udp::v4(), ec);
        if (!ec) {
            v4_sock.set_option(asio::socket_base::broadcast(true), ec);
            v4_ready = !ec;
        }
    }

    asio::ip::udp::socket v6_sock(io);
    bool v6_ready = false;
    if (enable_ipv6_) {
        v6_sock.open(asio::ip::udp::v6(), ec);
        if (!ec) {
            v6_sock.set_option(asio::ip::multicast::hops(1), ec);
            v6_ready = !ec;
        }
    }

    auto mcast_addr = asio::ip::make_address_v6(kIpv6MulticastGroup);

    while (!stop_requested_) {
        std::vector<NetInterface> targets;
        if (!iface_name_.empty()) {
            if (auto found = find_interface(iface_name_)) {
                targets.push_back(*found);
            }
        } else if (direct_mode_) {
            if (auto eth = pick_direct_ethernet_interface()) {
                targets.push_back(*eth);
            }
        } else {
            for (const auto& iface : list_interfaces()) {
                if (iface.is_up && iface.is_running && !iface.is_loopback) {
                    targets.push_back(iface);
                }
            }
        }

        // Send IPv4 broadcast
        if (v4_ready) {
            bool sent_specific = false;
            for (const auto& iface : targets) {
                if (!iface.ipv4_broadcast.empty()) {
                    asio::error_code bec;
                    auto baddr = asio::ip::make_address_v4(iface.ipv4_broadcast, bec);
                    if (!bec) {
                        v4_sock.send_to(asio::buffer(pkt),
                                        asio::ip::udp::endpoint(baddr, udp_port_), 0, bec);
                        sent_specific = true;
                    }
                }
            }
            if (!sent_specific && iface_name_.empty()) {
                asio::error_code bec;
                v4_sock.send_to(asio::buffer(pkt),
                                asio::ip::udp::endpoint(asio::ip::address_v4::broadcast(), udp_port_),
                                0, bec);
            }
        }

        // Send IPv6 link-local multicast on each target interface (works with zero IPv4/DHCP!)
        if (v6_ready) {
            for (const auto& iface : targets) {
                if (iface.index == 0 || iface.ipv6_link_local.empty()) continue;
                unsigned int ifidx = iface.index;
                ::setsockopt(v6_sock.native_handle(), IPPROTO_IPV6, IPV6_MULTICAST_IF,
                             &ifidx, sizeof(ifidx));
                auto scoped_mcast = mcast_addr;
                scoped_mcast.scope_id(ifidx);
                asio::error_code mec;
                v6_sock.send_to(asio::buffer(pkt),
                                asio::ip::udp::endpoint(scoped_mcast, udp_port_), 0, mec);
            }
        }

        // Sleep in short slices so stop() returns promptly
        for (int i = 0; i < 10 && !stop_requested_; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
}

std::vector<Peer> discover_peers(int timeout_ms,
                                 const std::string& iface_name,
                                 bool direct_mode,
                                 uint16_t udp_port) {
    asio::io_context io;
    std::vector<Peer> peers;
    std::set<std::string> seen;

    std::vector<NetInterface> target_ifaces;
    if (!iface_name.empty()) {
        if (auto found = find_interface(iface_name)) {
            target_ifaces.push_back(*found);
        }
    } else if (direct_mode) {
        if (auto eth = pick_direct_ethernet_interface()) {
            target_ifaces.push_back(*eth);
        }
    } else {
        for (const auto& iface : list_interfaces()) {
            if (iface.is_up && iface.is_running && !iface.is_loopback) {
                target_ifaces.push_back(iface);
            }
        }
    }

    asio::error_code ec;

    // IPv4 listener
    asio::ip::udp::socket v4_sock(io);
    bool v4_active = false;
    v4_sock.open(asio::ip::udp::v4(), ec);
    if (!ec) {
        enable_reuse_port(v4_sock.native_handle());
        v4_sock.bind(asio::ip::udp::endpoint(asio::ip::address_v4::any(), udp_port), ec);
        v4_active = !ec;
    }

    // IPv6 link-local multicast listener
    asio::ip::udp::socket v6_sock(io);
    bool v6_active = false;
    v6_sock.open(asio::ip::udp::v6(), ec);
    if (!ec) {
        enable_reuse_port(v6_sock.native_handle());
        v6_sock.set_option(asio::ip::v6_only(true), ec);
        v6_sock.bind(asio::ip::udp::endpoint(asio::ip::address_v6::any(), udp_port), ec);
        if (!ec) {
            auto mcast_addr = asio::ip::make_address_v6(kIpv6MulticastGroup);
            for (const auto& iface : target_ifaces) {
                if (iface.index == 0) continue;
                struct ipv6_mreq mreq{};
                auto bytes = mcast_addr.to_bytes();
                std::memcpy(&mreq.ipv6mr_multiaddr, bytes.data(), 16);
                mreq.ipv6mr_interface = iface.index;
                ::setsockopt(v6_sock.native_handle(), IPPROTO_IPV6, IPV6_JOIN_GROUP,
                             &mreq, sizeof(mreq));
            }
            v6_active = true;
        }
    }

    std::array<uint8_t, 256> v4_buf{};
    asio::ip::udp::endpoint v4_ep;

    std::function<void()> start_v4_recv = [&]() {
        v4_sock.async_receive_from(
            asio::buffer(v4_buf), v4_ep,
            [&](const asio::error_code& rec_ec, size_t len) {
                if (rec_ec) return;
                uint16_t port = 0;
                std::string host;
                if (parse_beacon_packet(v4_buf.data(), len, port, host)) {
                    std::string addr = v4_ep.address().to_string();
                    std::string key = addr + ":" + std::to_string(port);
                    if (seen.insert(key).second) {
                        Peer p;
                        p.address = addr;
                        p.hostname = host;
                        p.tcp_port = port;
                        p.is_ipv6 = false;
                        peers.push_back(std::move(p));
                    }
                }
                start_v4_recv();
            });
    };

    std::array<uint8_t, 256> v6_buf{};
    asio::ip::udp::endpoint v6_ep;

    std::function<void()> start_v6_recv = [&]() {
        v6_sock.async_receive_from(
            asio::buffer(v6_buf), v6_ep,
            [&](const asio::error_code& rec_ec, size_t len) {
                if (rec_ec) return;
                uint16_t port = 0;
                std::string host;
                if (parse_beacon_packet(v6_buf.data(), len, port, host)) {
                    auto v6_addr = v6_ep.address().to_v6();
                    std::string ifname;
                    if (v6_addr.scope_id() != 0) {
                        char name_buf[IF_NAMESIZE] = {};
                        if (::if_indextoname(static_cast<unsigned int>(v6_addr.scope_id()), name_buf)) {
                            ifname = name_buf;
                        }
                    }
                    std::string addr = v6_addr.to_string();
                    // Asio's to_string() already includes %scope on Linux when scope_id != 0
                    if (addr.find('%') == std::string::npos && !ifname.empty()) {
                        addr += "%" + ifname;
                    }
                    std::string key = addr + ":" + std::to_string(port);
                    if (seen.insert(key).second) {
                        Peer p;
                        p.address = addr;
                        p.hostname = host;
                        p.interface = ifname;
                        p.tcp_port = port;
                        p.is_ipv6 = true;
                        peers.push_back(std::move(p));
                    }
                }
                start_v6_recv();
            });
    };

    if (v4_active) start_v4_recv();
    if (v6_active) start_v6_recv();

    asio::steady_timer timer(io, std::chrono::milliseconds(timeout_ms));
    timer.async_wait([&](const asio::error_code&) {
        asio::error_code ignore_ec;
        if (v4_active) v4_sock.close(ignore_ec);
        if (v6_active) v6_sock.close(ignore_ec);
    });

    io.run();

    // Deduplicate peers discovered on both IPv4 and IPv6 (same hostname + port).
    std::vector<Peer> deduped;
    for (auto& p : peers) {
        bool merged = false;
        for (auto& existing : deduped) {
            if (existing.hostname == p.hostname && existing.tcp_port == p.tcp_port) {
                if (direct_mode && p.is_ipv6 && !existing.is_ipv6) {
                    existing = p;
                } else if (!direct_mode && !p.is_ipv6 && existing.is_ipv6) {
                    existing = p;
                }
                merged = true;
                break;
            }
        }
        if (!merged) {
            deduped.push_back(std::move(p));
        }
    }
    return deduped;
}

}  // namespace fileshare
