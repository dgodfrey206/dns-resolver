#ifndef PARSER_HPP
#define PARSER_HPP

#include <string>
#include <span>
#include <iostream>
#include <algorithm>
#include "DNS_Packet.hpp"
#include "Utility.hpp"
#include "Resource_Record.hpp"
using namespace std;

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

    static string get_readable_ipv4(std::span<std::uint8_t> ip) {
        const char* sep = "";
        string res;
        for (int i = 0; i < ip.size(); i++) {
            res += sep + std::to_string(static_cast<std::uint8_t>(ip[i]));
            sep = ".";
        }
        return res;
    }

    static DNS_Packet parse_dns(std::span<std::uint8_t> buffer) {
        DNS_Packet packet{};
        packet.id = static_cast<uint16_t>(buffer[0]) << 8 | buffer[1]; // the first and second byte make up the trans id
        packet.flags = static_cast<uint16_t>(buffer[2]) << 8 | buffer[3];
        
        int cur = sizeof(std::uint16_t) * 2; // skip id and flags

        auto consume_uint16_t = [&]() { return Parser::consume_double_octet(buffer, cur); };

        packet.qdcount = consume_uint16_t();
        packet.ancount = consume_uint16_t();
        packet.nscount = consume_uint16_t();
        packet.arcount = consume_uint16_t();

        /*
        if (packet.qdcount > 0) {
            error
        }*/
        for (auto i = 0; i < packet.qdcount; i++) {
            packet.questions.emplace_back();
            cur = Parser::read_name(HEADER_BLOCK_SIZE, buffer, packet.questions.back().qname_);
            packet.questions.back().qtype_ = consume_uint16_t();
            packet.questions.back().qclass_ = consume_uint16_t();
        }

        for (int i = 0; i < packet.ancount; i++)
            packet.answers.push_back(Resource_Record::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.nscount; i++)
            packet.authority.push_back(Resource_Record::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.arcount; i++)
            packet.additional.push_back(Resource_Record::make_resource_record(buffer, cur));
        return packet;
    }
};

inline void unpack_resource_record(std::span<std::uint8_t const> buffer, Resource_Record& record) {
    std::vector<std::uint8_t> unpacked_name;
    unpack_labeled_string(buffer, record.name_, 0, std::back_inserter(unpacked_name));
    record.name_ = unpacked_name;

    int pos = 0;
    std::vector<std::uint8_t> data;
    // RDATA
    switch (record.type_) {
    case 0x6: { // SOA
        pos = unpack_labeled_string(buffer, record.rdata_, pos, std::back_inserter(data)); // MNAME
        pos = unpack_labeled_string(buffer, record.rdata_, pos, std::back_inserter(data)); // RNAME
        data.reserve(data.size() + sizeof(std::uint32_t) * 5);
        std::copy(record.rdata_.begin() + pos, record.rdata_.end(), std::back_inserter(data)); // SERIAL, REFRESH, RETRY, EXPIRE, TTL
        break;
    }
    case 0x5: { // CNAME
        pos = unpack_labeled_string(buffer, record.rdata_, pos, std::back_inserter(data));
        break;
    }}
    record.rdata_ = data;
}

#endif