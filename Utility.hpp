#ifndef UTILITY_HPP
#define UTILITY_HPP

#include <asio.hpp>
#include <string>

#define LOG(x) std::cout << __PRETTY_FUNCTION__ << ": " << x << endl

inline constexpr auto HEADER_BLOCK_SIZE = 12;
inline constexpr auto DNS_PORT = 53;
inline constexpr std::string_view ROOT_NS_IP = "198.41.0.4";
asio::ip::udp::endpoint make_endpoint(std::string_view sv) {
    return asio::ip::udp::endpoint(asio::ip::make_address(sv), DNS_PORT);
}
asio::ip::udp::endpoint make_ipv6_endpoint(std::string_view sv) {
    return asio::ip::udp::endpoint(asio::ip::make_address(sv), DNS_PORT);
}
asio::ip::udp::endpoint root_ns_endpoint = make_endpoint(ROOT_NS_IP);

#endif