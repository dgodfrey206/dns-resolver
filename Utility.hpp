#ifndef UTILITY_HPP
#define UTILITY_HPP

#include <asio.hpp>
#include <string>

#define LOG(x) std::cout << __PRETTY_FUNCTION__ << ": " << x << endl

inline constexpr auto HEADER_BLOCK_SIZE = 12;
inline constexpr auto DNS_PORT = 53;
inline constexpr std::string_view ROOT_NS_IP = "198.41.0.4";
inline asio::ip::udp::endpoint make_endpoint(asio::ip::address address) {
    return asio::ip::udp::endpoint(address, DNS_PORT);
}

inline asio::ip::udp::endpoint root_ns_endpoint = make_endpoint(asio::ip::address_v4::from_string(ROOT_NS_IP.data()));

template<class Iterator>
inline void unpack_labeled_string(std::span<const std::uint8_t> buffer, std::span<const std::uint8_t> data, std::size_t index, Iterator it, bool to_ascii = false) {
    while (data[index] != 0) {
        if ((data[index] & 0xc0) == 0xc0) {
            return unpack_labeled_string(buffer, buffer, static_cast<uint16_t>(data[index] & ~0xc0) << 8 | data[index + 1], it, to_ascii);
        } else {
            if (to_ascii) {
                char label[6] = {};
                std::to_chars(label, label + 6, data[index]);
                for (char* cur = label; *cur; cur++)
                    *it++ = *cur;
            } else {
                *it++ = data[index];
            }
            std::copy(data.begin() + index + 1, data.begin() + index + 1 + data[index], it);
            index += data[index] + 1;
        }            
    }
    if (to_ascii)
        *it++ = '0';
    else
        *it++ = 0;
}

inline void print_labeled_string(std::span<const std::uint8_t> buffer, std::span<const std::uint8_t> data, std::size_t index, std::ostream& os) {
    unpack_labeled_string(buffer, data, index, std::ostreambuf_iterator<char>(os), true);
}

#endif