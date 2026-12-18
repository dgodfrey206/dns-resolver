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
inline void unpack_labeled_string(std::span<const std::uint8_t> buffer, std::span<const std::uint8_t> data, std::size_t index, Iterator it, bool as_text = false) {
    auto ptr = &data;
    int pos = -1;
    while ((*ptr)[index] != 0) {
        if (((*ptr)[index] & 0xc0) == 0xc0) {
            ptr = &buffer;
            if (pos == -1) pos = static_cast<uint16_t>(data[index] & ~0xc0) << 8 | data[index + 1];
        } else {
            if (as_text) {
                char label[6] = {};
                std::to_chars(label, label + 6, (*ptr)[index]);
                for (char* cur = label; *cur; cur++)
                    *it++ = *cur;
            } else {
                *it++ = (*ptr)[index];
            }
            std::copy(ptr->begin() + index + 1, ptr->begin() + index + 1 + (*ptr)[index], it);
            index += (*ptr)[index] + 1;
        }
    }
    if (as_text)
        *it++ = '0';
    else
        *it++ = 0;
}

inline void print_labeled_string(std::span<const std::uint8_t> buffer, std::span<const std::uint8_t> data, std::size_t index, std::ostream& os) {
    unpack_labeled_string(buffer, data, index, std::ostreambuf_iterator<char>(os), true);
}

#endif