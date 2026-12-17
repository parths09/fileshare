#include "discovery.hpp"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <asio.hpp>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>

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

std::array<uint8_t, kProbePacketSize> build_probe_packet() {
    std::array<uint8_t, kProbePacketSize> pkt{};
    std::memcpy(pkt.data(), kProbeMagic, 4);
    pkt[4] = kProtocolVersion;
    return pkt;
}

bool is_probe_packet(const uint8_t* data, size_t len) {
    return len >= kProbePacketSize &&
           std::memcmp(data, kProbeMagic, 4) == 0 &&
           data[4] == kProtocolVersion;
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

bool is_virtual_bridge(const std::string& name) {
    return name.rfind("docker", 0) == 0 ||
           name.rfind("br-", 0) == 0 ||
           name.rfind("veth", 0) == 0 ||
           name.rfind("virbr", 0) == 0;
}

std::vector<NetInterface> select_discovery_ifaces(const std::string& iface_name, bool direct_mode) {
    std::vector<NetInterface> targets;
    if (!iface_name.empty()) {
        if (auto found = find_interface(iface_name)) {
            targets.push_back(*found);
        }
        return targets;
    }
    if (direct_mode) {
        if (auto eth = pick_direct_ethernet_interface()) {
            targets.push_back(*eth);
        }
        return targets;
    }

    // Prefer physical LAN/Wi-Fi interfaces; fall back to all UP non-loopback (e.g. inside containers)
    auto all = list_interfaces();
    for (const auto& iface : all) {
        if (iface.is_up && iface.is_running && !iface.is_loopback && !is_virtual_bridge(iface.name)) {
            targets.push_back(iface);
        }
    }
    if (targets.empty()) {
        for (const auto& iface : all) {
            if (iface.is_up && iface.is_running && !iface.is_loopback) {
                targets.push_back(iface);
            }
        }
    }
    return targets;
}

void join_v4_multicast_all(int fd, const std::vector<NetInterface>& targets) {
    struct in_addr maddr{};
    if (::inet_pton(AF_INET, kIpv4MulticastGroup, &maddr) != 1) return;

    bool joined_any = false;
    for (const auto& iface : targets) {
        if (iface.ipv4.empty()) continue;
        struct ip_mreq mreq{};
        mreq.imr_multiaddr = maddr;
        if (::inet_pton(AF_INET, iface.ipv4.c_str(), &mreq.imr_interface) == 1) {
            if (::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == 0) {
                joined_any = true;
            }
        }
    }
    if (!joined_any) {
        struct ip_mreq mreq{};
        mreq.imr_multiaddr = maddr;
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        ::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    }
}

void join_v6_multicast_all(int fd, const std::vector<NetInterface>& targets) {
    auto mcast_addr = asio::ip::make_address_v6(kIpv6MulticastGroup);
    auto bytes = mcast_addr.to_bytes();
    for (const auto& iface : targets) {
        if (iface.index == 0) continue;
        struct ipv6_mreq mreq{};
        std::memcpy(&mreq.ipv6mr_multiaddr, bytes.data(), 16);
        mreq.ipv6mr_interface = iface.index;
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof(mreq));
    }
}

// Reads active IPv4 neighbors from Linux /proc/net/arp (works on /16, /20, /24 campus & home LANs).
std::vector<std::string> read_arp_neighbors(const std::set<std::string>& allowed_ifaces) {
    std::vector<std::string> ips;
    std::ifstream in("/proc/net/arp");
    if (!in) return ips;
    std::string line;
    std::getline(in, line);  // skip header
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string ip, hw_type, flags, hw_addr, mask, dev;
        if (!(iss >> ip >> hw_type >> flags >> hw_addr >> mask >> dev)) continue;
        if (hw_addr == "00:00:00:00:00:00") continue;
        if (!allowed_ifaces.empty() && allowed_ifaces.count(dev) == 0) continue;
        ips.push_back(ip);
    }
    return ips;
}

// Sends lightweight 8-byte unicast FSHP probes to ARP neighbors and the local /24 subnet.
// Unlike broadcast/multicast, unicast probes:
//   1. Pass through Wi-Fi routers/APs that drop client broadcast/multicast frames.
//   2. Create a stateful conntrack entry so replies bypass UFW/iptables on the sender!
void send_unicast_lan_probes(asio::ip::udp::socket* v4_sock,
                             const uint8_t* data, size_t len,
                             uint16_t udp_port,
                             const std::vector<NetInterface>& targets) {
    if (!v4_sock || !v4_sock->is_open()) return;

    std::set<std::string> self_ips;
    std::set<std::string> allowed_devs;
    std::set<uint32_t> probed_ips;

    for (const auto& iface : targets) {
        if (!iface.ipv4.empty()) self_ips.insert(iface.ipv4);
        if (!iface.name.empty()) allowed_devs.insert(iface.name);
    }

    auto probe_addr = [&](const asio::ip::address_v4& addr) {
        uint32_t h = addr.to_uint();
        if (!probed_ips.insert(h).second) return;
        if (self_ips.count(addr.to_string()) > 0) return;
        asio::error_code ec;
        v4_sock->send_to(asio::buffer(data, len), asio::ip::udp::endpoint(addr, udp_port), 0, ec);
    };

    // 1. Probe all known ARP neighbors first (handles /16, /20, /24 subnets instantly)
    for (const auto& ip_str : read_arp_neighbors(allowed_devs)) {
        asio::error_code ec;
        auto addr = asio::ip::make_address_v4(ip_str, ec);
        if (!ec) probe_addr(addr);
    }

    // 2. Probe the local /24 around each target interface's IPv4 (254 x 8B = ~2 KiB total)
    for (const auto& iface : targets) {
        if (iface.ipv4.empty()) continue;
        asio::error_code ec;
        auto self = asio::ip::make_address_v4(iface.ipv4, ec);
        if (ec) continue;
        uint32_t base = self.to_uint() & 0xFFFFFF00U;
        for (uint32_t host = 1; host <= 254; ++host) {
            probe_addr(asio::ip::address_v4(base | host));
        }
    }
}

// Sends a UDP payload via:
//   - IPv4 subnet broadcast per interface
//   - IPv4 limited broadcast (255.255.255.255)
//   - IPv4 local multicast (239.255.70.83) per interface (IP_MULTICAST_IF)
//   - IPv6 link-local multicast (ff02::4653) per interface (IPV6_MULTICAST_IF + scope_id)
void send_discovery_burst(asio::ip::udp::socket* v4_sock,
                          asio::ip::udp::socket* v6_sock,
                          const uint8_t* data, size_t len,
                          uint16_t udp_port,
                          const std::vector<NetInterface>& targets,
                          const std::string& explicit_iface) {
    if (v4_sock && v4_sock->is_open()) {
        auto v4_mcast = asio::ip::make_address_v4(kIpv4MulticastGroup);
        asio::ip::udp::endpoint mcast_ep(v4_mcast, udp_port);

        for (const auto& iface : targets) {
            if (!iface.ipv4_broadcast.empty()) {
                asio::error_code bec;
                auto baddr = asio::ip::make_address_v4(iface.ipv4_broadcast, bec);
                if (!bec) {
                    v4_sock->send_to(asio::buffer(data, len),
                                     asio::ip::udp::endpoint(baddr, udp_port), 0, bec);
                }
            }
            if (!iface.ipv4.empty()) {
                struct in_addr ifaddr{};
                if (::inet_pton(AF_INET, iface.ipv4.c_str(), &ifaddr) == 1) {
                    ::setsockopt(v4_sock->native_handle(), IPPROTO_IP, IP_MULTICAST_IF,
                                 &ifaddr, sizeof(ifaddr));
                    asio::error_code mec;
                    v4_sock->send_to(asio::buffer(data, len), mcast_ep, 0, mec);
                }
            }
        }
        // Also send limited broadcast 255.255.255.255 when not locked to a single NIC
        if (explicit_iface.empty()) {
            asio::error_code bec;
            v4_sock->send_to(asio::buffer(data, len),
                             asio::ip::udp::endpoint(asio::ip::address_v4::broadcast(), udp_port),
                             0, bec);
        }
    }

    if (v6_sock && v6_sock->is_open()) {
        auto mcast_addr = asio::ip::make_address_v6(kIpv6MulticastGroup);
        for (const auto& iface : targets) {
            if (iface.index == 0 || iface.ipv6_link_local.empty()) continue;
            unsigned int ifidx = iface.index;
            ::setsockopt(v6_sock->native_handle(), IPPROTO_IPV6, IPV6_MULTICAST_IF,
                         &ifidx, sizeof(ifidx));
            auto scoped_mcast = mcast_addr;
            scoped_mcast.scope_id(ifidx);
            asio::error_code mec;
            v6_sock->send_to(asio::buffer(data, len),
                             asio::ip::udp::endpoint(scoped_mcast, udp_port), 0, mec);
        }
    }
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
    auto targets = select_discovery_ifaces(iface_name_, direct_mode_);

    asio::error_code ec;

    // IPv4 socket: binds to udp_port_ (with SO_REUSEPORT) so it can BOTH broadcast AND reply
    // immediately via unicast to incoming FSHP probe packets from senders!
    asio::ip::udp::socket v4_sock(io);
    bool v4_ready = false;
    bool v4_bound = false;
    if (enable_ipv4_) {
        v4_sock.open(asio::ip::udp::v4(), ec);
        if (!ec) {
            enable_reuse_port(v4_sock.native_handle());
            v4_sock.set_option(asio::socket_base::broadcast(true), ec);
            v4_sock.set_option(asio::ip::multicast::hops(1), ec);
            v4_sock.set_option(asio::ip::multicast::enable_loopback(true), ec);
            v4_ready = true;

            asio::error_code bec;
            v4_sock.bind(asio::ip::udp::endpoint(asio::ip::address_v4::any(), udp_port_), bec);
            if (!bec) {
                join_v4_multicast_all(v4_sock.native_handle(), targets);
                v4_bound = true;
            }
        }
    }

    asio::ip::udp::socket v6_sock(io);
    bool v6_ready = false;
    bool v6_bound = false;
    if (enable_ipv6_) {
        v6_sock.open(asio::ip::udp::v6(), ec);
        if (!ec) {
            enable_reuse_port(v6_sock.native_handle());
            v6_sock.set_option(asio::ip::v6_only(true), ec);
            v6_sock.set_option(asio::ip::multicast::hops(1), ec);
            v6_sock.set_option(asio::ip::multicast::enable_loopback(true), ec);
            v6_ready = true;

            asio::error_code bec;
            v6_sock.bind(asio::ip::udp::endpoint(asio::ip::address_v6::any(), udp_port_), bec);
            if (!bec) {
                join_v6_multicast_all(v6_sock.native_handle(), targets);
                v6_bound = true;
            }
        }
    }

    // Listen for active FSHP probes and reply immediately via direct unicast (passes stateful firewalls!)
    std::array<uint8_t, 64> v4_probe_buf{};
    asio::ip::udp::endpoint v4_sender;
    std::function<void()> recv_v4_probe = [&]() {
        v4_sock.async_receive_from(
            asio::buffer(v4_probe_buf), v4_sender,
            [&](const asio::error_code& rec_ec, size_t len) {
                if (rec_ec || stop_requested_) return;
                if (is_probe_packet(v4_probe_buf.data(), len)) {
                    asio::error_code sec;
                    v4_sock.send_to(asio::buffer(pkt), v4_sender, 0, sec);
                }
                recv_v4_probe();
            });
    };

    std::array<uint8_t, 64> v6_probe_buf{};
    asio::ip::udp::endpoint v6_sender;
    std::function<void()> recv_v6_probe = [&]() {
        v6_sock.async_receive_from(
            asio::buffer(v6_probe_buf), v6_sender,
            [&](const asio::error_code& rec_ec, size_t len) {
                if (rec_ec || stop_requested_) return;
                if (is_probe_packet(v6_probe_buf.data(), len)) {
                    asio::error_code sec;
                    v6_sock.send_to(asio::buffer(pkt), v6_sender, 0, sec);
                }
                recv_v6_probe();
            });
    };

    if (v4_bound) recv_v4_probe();
    if (v6_bound) recv_v6_probe();

    // Periodic beacon timer (every 500ms) + stop-flag check (every 100ms)
    asio::steady_timer tick(io);
    int ticks_since_beacon = 5;  // fire immediately on start

    std::function<void()> on_tick = [&]() {
        if (stop_requested_) {
            asio::error_code ignore;
            if (v4_ready) v4_sock.close(ignore);
            if (v6_ready) v6_sock.close(ignore);
            return;
        }
        if (++ticks_since_beacon >= 5) {
            ticks_since_beacon = 0;
            auto live_targets = select_discovery_ifaces(iface_name_, direct_mode_);
            send_discovery_burst(v4_ready ? &v4_sock : nullptr,
                                 v6_ready ? &v6_sock : nullptr,
                                 pkt.data(), pkt.size(), udp_port_,
                                 live_targets, iface_name_);
        }
        tick.expires_after(std::chrono::milliseconds(100));
        tick.async_wait([&](const asio::error_code& tec) {
            if (!tec) on_tick();
        });
    };

    on_tick();
    io.run();
}

std::vector<Peer> discover_peers(int timeout_ms,
                                 const std::string& iface_name,
                                 bool direct_mode,
                                 uint16_t udp_port) {
    asio::io_context io;
    std::vector<Peer> peers;
    std::set<std::string> seen;

    auto target_ifaces = select_discovery_ifaces(iface_name, direct_mode);
    auto probe = build_probe_packet();

    asio::error_code ec;

    // 1. Passive listener sockets (bound to udp_port for periodic beacons)
    asio::ip::udp::socket v4_listen(io);
    bool v4_listen_ok = false;
    v4_listen.open(asio::ip::udp::v4(), ec);
    if (!ec) {
        enable_reuse_port(v4_listen.native_handle());
        v4_listen.set_option(asio::socket_base::broadcast(true), ec);
        v4_listen.bind(asio::ip::udp::endpoint(asio::ip::address_v4::any(), udp_port), ec);
        if (!ec) {
            join_v4_multicast_all(v4_listen.native_handle(), target_ifaces);
            v4_listen_ok = true;
        }
    }

    asio::ip::udp::socket v6_listen(io);
    bool v6_listen_ok = false;
    v6_listen.open(asio::ip::udp::v6(), ec);
    if (!ec) {
        enable_reuse_port(v6_listen.native_handle());
        v6_listen.set_option(asio::ip::v6_only(true), ec);
        v6_listen.bind(asio::ip::udp::endpoint(asio::ip::address_v6::any(), udp_port), ec);
        if (!ec) {
            join_v6_multicast_all(v6_listen.native_handle(), target_ifaces);
            v6_listen_ok = true;
        }
    }

    // 2. Active probe sockets (ephemeral port -> unicast replies bypass stateful host firewalls like UFW!)
    asio::ip::udp::socket v4_probe(io);
    bool v4_probe_ok = false;
    v4_probe.open(asio::ip::udp::v4(), ec);
    if (!ec) {
        v4_probe.set_option(asio::socket_base::broadcast(true), ec);
        v4_probe.set_option(asio::ip::multicast::hops(1), ec);
        v4_probe.set_option(asio::ip::multicast::enable_loopback(true), ec);
        v4_probe.bind(asio::ip::udp::endpoint(asio::ip::address_v4::any(), 0), ec);
        v4_probe_ok = !ec;
    }

    asio::ip::udp::socket v6_probe(io);
    bool v6_probe_ok = false;
    v6_probe.open(asio::ip::udp::v6(), ec);
    if (!ec) {
        v6_probe.set_option(asio::ip::v6_only(true), ec);
        v6_probe.set_option(asio::ip::multicast::hops(1), ec);
        v6_probe.set_option(asio::ip::multicast::enable_loopback(true), ec);
        v6_probe.bind(asio::ip::udp::endpoint(asio::ip::address_v6::any(), 0), ec);
        v6_probe_ok = !ec;
    }

    auto record_v4 = [&](const uint8_t* data, size_t len, const asio::ip::udp::endpoint& ep) {
        uint16_t port = 0;
        std::string host;
        if (!parse_beacon_packet(data, len, port, host)) return;
        std::string addr = ep.address().to_string();
        std::string key = addr + ":" + std::to_string(port);
        if (seen.insert(key).second) {
            Peer p;
            p.address = addr;
            p.hostname = host;
            p.tcp_port = port;
            p.is_ipv6 = false;
            peers.push_back(std::move(p));
        }
    };

    auto record_v6 = [&](const uint8_t* data, size_t len, const asio::ip::udp::endpoint& ep) {
        uint16_t port = 0;
        std::string host;
        if (!parse_beacon_packet(data, len, port, host)) return;
        auto v6_addr = ep.address().to_v6();
        std::string ifname;
        if (v6_addr.scope_id() != 0) {
            char name_buf[IF_NAMESIZE] = {};
            if (::if_indextoname(static_cast<unsigned int>(v6_addr.scope_id()), name_buf)) {
                ifname = name_buf;
            }
        }
        std::string addr = v6_addr.to_string();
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
    };

    std::array<uint8_t, 256> b1{}, b2{}, b3{}, b4{};
    asio::ip::udp::endpoint ep1, ep2, ep3, ep4;

    std::function<void()> recv1 = [&]() {
        v4_listen.async_receive_from(asio::buffer(b1), ep1, [&](const asio::error_code& r_ec, size_t n) {
            if (r_ec) return;
            record_v4(b1.data(), n, ep1);
            recv1();
        });
    };
    std::function<void()> recv2 = [&]() {
        v6_listen.async_receive_from(asio::buffer(b2), ep2, [&](const asio::error_code& r_ec, size_t n) {
            if (r_ec) return;
            record_v6(b2.data(), n, ep2);
            recv2();
        });
    };
    std::function<void()> recv3 = [&]() {
        v4_probe.async_receive_from(asio::buffer(b3), ep3, [&](const asio::error_code& r_ec, size_t n) {
            if (r_ec) return;
            record_v4(b3.data(), n, ep3);
            recv3();
        });
    };
    std::function<void()> recv4 = [&]() {
        v6_probe.async_receive_from(asio::buffer(b4), ep4, [&](const asio::error_code& r_ec, size_t n) {
            if (r_ec) return;
            record_v6(b4.data(), n, ep4);
            recv4();
        });
    };

    if (v4_listen_ok) recv1();
    if (v6_listen_ok) recv2();
    if (v4_probe_ok) recv3();
    if (v6_probe_ok) recv4();

    // Send active probe bursts every 400ms during discovery, plus one unicast LAN sweep
    // (ARP neighbors + local /24) so discovery works even when Wi-Fi APs drop broadcasts or UFW is on!
    bool unicast_swept = false;
    asio::steady_timer probe_timer(io);
    std::function<void()> fire_probe = [&]() {
        send_discovery_burst(v4_probe_ok ? &v4_probe : nullptr,
                             v6_probe_ok ? &v6_probe : nullptr,
                             probe.data(), probe.size(), udp_port,
                             target_ifaces, iface_name);
        if (!direct_mode && !unicast_swept && v4_probe_ok) {
            unicast_swept = true;
            send_unicast_lan_probes(&v4_probe, probe.data(), probe.size(), udp_port, target_ifaces);
        }
        probe_timer.expires_after(std::chrono::milliseconds(400));
        probe_timer.async_wait([&](const asio::error_code& pec) {
            if (!pec) fire_probe();
        });
    };
    fire_probe();

    asio::steady_timer deadline(io, std::chrono::milliseconds(timeout_ms));
    deadline.async_wait([&](const asio::error_code&) {
        asio::error_code ignore;
        probe_timer.cancel();
        if (v4_listen_ok) v4_listen.close(ignore);
        if (v6_listen_ok) v6_listen.close(ignore);
        if (v4_probe_ok) v4_probe.close(ignore);
        if (v6_probe_ok) v6_probe.close(ignore);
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
