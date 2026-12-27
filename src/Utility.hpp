#ifndef UTILITY_HPP
#define UTILITY_HPP

#include <asio.hpp>
#include <string>
#include <span>

#define LOG(x) std::cout << __PRETTY_FUNCTION__ << ": " << x << std::endl

inline constexpr auto HEADER_BLOCK_SIZE = 12;
inline constexpr auto DNS_PORT = 53;
inline constexpr std::string_view ROOT_NS_IP = "198.41.0.4";
inline asio::ip::udp::endpoint make_endpoint(asio::ip::address address) {
    return asio::ip::udp::endpoint(address, DNS_PORT);
}

inline asio::ip::udp::endpoint root_ns_endpoint = make_endpoint(asio::ip::make_address_v4(ROOT_NS_IP));

template<class Iterator>
inline std::size_t unpack_labeled_string(std::span<const std::uint8_t> buffer, std::span<const std::uint8_t> data, std::size_t index, Iterator it, bool as_text = false) {
    auto ptr = &data;
    int prev = -1;
    while ((*ptr)[index] != 0) {
        uint8_t value = (*ptr)[index];
        if ((value & 0xc0) == 0xc0) {
            ptr = &buffer;
            if (prev == -1) prev = index;
            index = static_cast<uint16_t>(value & ~0xc0) << 8 | (*ptr)[index + 1];
        } else {
            if (as_text) {
                char label[6] = {};
                std::to_chars(label, label + 6, value);
                for (char* cur = label; *cur; cur++)
                    *it++ = *cur;
            } else {
                *it++ = value;
            }
            std::copy(ptr->begin() + index + 1, ptr->begin() + index + 1 + value, it);
            index += value + 1;
        }
    }
    if (as_text) *it++ = '0';
    else         *it++ = 0;
    if (prev != -1)
        return prev + 2;
    return index + 1;
}

inline void print_labeled_string(std::span<const std::uint8_t> buffer, std::span<const std::uint8_t> data, std::size_t index, std::ostream& os) {
    unpack_labeled_string(buffer, data, index, std::ostreambuf_iterator<char>(os), true);
}

#endif