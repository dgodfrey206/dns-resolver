#ifndef PARSER_HPP
#define PARSER_HPP

#include <string>
#include <span>
#include <iostream>
#include <algorithm>
#include <string>
#include "DNS_Packet.hpp"
#include "Utility.hpp"
#include "Resource_Record.hpp"

struct Parser {
    static uint16_t consume_double_octet(std::span<uint8_t> buffer, int& cur) {
        uint16_t res = static_cast<std::uint16_t>(buffer[cur]) << 8 | buffer[cur + 1];
        cur += 2;
        return res;
    };

    template<class T>
    static int read_name(int cur, std::span<std::uint8_t> const& buf, T& name) {
        // buf must be the full packet buffer to handle compression pointers
        return unpack_labeled_string(buf, buf, cur, std::back_inserter(name));
    }

    static std::string get_readable_ip_address(std::span<std::uint8_t const> ip) {
        const char* sep = "";
        std::string res;
        if (ip.size() == 4) {
            for (std::size_t i = 0; i < ip.size(); i++) {
                res += sep + std::to_string(static_cast<std::uint8_t>(ip[i]));
                sep = ".";
            }
        } else if (ip.size() == 6) {
            for (std::size_t i = 0; i < ip.size(); i += 2) {
                char temp[5] = {};
                std::uint16_t value = static_cast<std::uint16_t>(ip[i]) << 8 | ip[i+1];
                std::to_chars(temp, temp + 5, value, 16);
                res += sep;
                res += temp;
                sep = ":";
            }
        }
        return res;
    }

    static std::optional<DNS_Packet> parse_dns(std::span<std::uint8_t> buffer) {
        DNS_Packet packet{};
        packet.id = static_cast<uint16_t>(buffer[0]) << 8 | buffer[1]; // the first and second byte make up the trans id
        packet.flags = static_cast<uint16_t>(buffer[2]) << 8 | buffer[3];
        
        int cur = sizeof(std::uint16_t) * 2; // skip id and flags

        auto consume_uint16_t = [&]() { return Parser::consume_double_octet(buffer, cur); };

        packet.qdcount = consume_uint16_t();
        packet.ancount = consume_uint16_t();
        packet.nscount = consume_uint16_t();
        packet.arcount = consume_uint16_t();

        if (packet.qdcount > 1) {
            return std::nullopt;
        }

        cur = Parser::read_name(HEADER_BLOCK_SIZE, buffer, packet.question->qname_);
        Parser::extract_labels(packet.question->qname_, packet.question->labels_);
        packet.question->qtype_ = consume_uint16_t();
        packet.question->qclass_ = consume_uint16_t();

        for (int i = 0; i < packet.ancount; i++)
            packet.answers.push_back(Resource_Record::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.nscount; i++)
            packet.authority.push_back(Resource_Record::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.arcount; i++)
            packet.additional.push_back(Resource_Record::make_resource_record(buffer, cur));
        return packet;
    }

    static void extract_labels(std::span<std::uint8_t const> qname, std::vector<std::size_t>& labels) {
        for (int i = 0; qname[i] != 0; i += qname[i] + 1) {
            labels.push_back(i);
        }
    }
};

#endif