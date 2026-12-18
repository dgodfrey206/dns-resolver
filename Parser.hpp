#ifndef PARSER_HPP
#define PARSER_HPP

#include <string>
#include <span>
#include <iostream>
#include <algorithm>
#include "Resource_Record.hpp"
#include "Question.hpp"
#include "DNS_Packet.hpp"
#include "Utility.hpp"
using namespace std;

struct Parser {
    static uint16_t consume_double_octet(std::span<uint8_t> buffer, int& cur) {
        uint16_t res = static_cast<std::uint16_t>(buffer[cur]) << 8 | buffer[cur + 1];
        cur += 2;
        return res;
    };

    template<class T>
    static int read_name(int cur, std::span<std::uint8_t> const& buf, T& name) {
        int pos = cur, prev = -1;
        while (buf[pos] != 0) {
            if ((buf[pos] & 0xc0) == 0xc0) {
                if (prev == -1) prev = pos;
                pos = (static_cast<uint16_t>(buf[pos] & ~0xc0) << 8) | buf[pos + 1];
            } else {
                name.insert(name.end(), buf.begin() + pos, buf.begin() + pos + 1 + buf[pos]);
                pos += buf[pos] + 1;
            }
        }
        name.push_back(0);
        if (prev != -1)
            return prev + 2;
        return pos + 1;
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

    static Resource_Record make_resource_record(std::span<std::uint8_t> buffer, int& cur) {
        Resource_Record res;
        cur = read_name(cur, buffer, res.name_);
        res.type_ = consume_double_octet(buffer, cur);
        res.class_ = consume_double_octet(buffer, cur);
        res.ttl_ = consume_double_octet(buffer, cur);
        res.ttl_ = (res.ttl_ << 16) | consume_double_octet(buffer, cur);
        res.rdlength_ = consume_double_octet(buffer, cur);
        for (int i = 0; i < res.rdlength_; i++) {
            res.rdata_.push_back(buffer[cur++]);
        }
        /*switch (res.type_) {
        case 0x2:
        case 0x5:
            cur = read_name(cur, buffer, res.rdata_);
            break;
        case 0x1: { // iPv4
            const char* sep = "";
            for (int i = 0; i < res.rdlength_; i++) {
                res.rdata_ += sep + std::to_string(static_cast<std::uint8_t>(buffer[cur++]));
                sep = ".";
            }
            break;
        }
        case 0x1c: { // iPv6
            const char* sep = "";
            for (int i = 0; i < res.rdlength_; i += 2, cur += 2) {
                char temp[5] = {};
                std::uint16_t value = static_cast<std::uint16_t>(buffer[cur]) << 8 | buffer[cur+1];
                std::to_chars(temp, temp + 5, value, 16);
                res.rdata_ += sep;
                res.rdata_ += temp;
                sep = ":";
            }
            break;
        }
        default:
            cur += res.rdlength_;
            break;
        }*/

        return res;
    }

    template<class View>
    static void print_label_formatted_name(View view, std::ostream& os) {
        int pos = 0;
        while (view[pos] != 0) {
            char label[6] = {};
            std::to_chars(label, label + 6, view[pos]);
            os << label;
            std::copy(view.begin() + pos + 1, view.begin() + pos + 1 + view[pos], ostreambuf_iterator<char>(os));
            pos += view[pos] + 1;
        }
        os << 0;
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

        for (auto i = 0; i < packet.qdcount; i++) {
            packet.questions.emplace_back();
            cur = Parser::read_name(HEADER_BLOCK_SIZE, buffer, packet.questions.back().qname_);
            packet.questions.back().qtype_ = consume_uint16_t();
            packet.questions.back().qclass_ = consume_uint16_t();
        }

        for (int i = 0; i < packet.ancount; i++)
            packet.answers.push_back(Parser::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.nscount; i++)
            packet.authority.push_back(Parser::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.arcount; i++)
            packet.additional.push_back(Parser::make_resource_record(buffer, cur));
        return packet;
    }
};

inline std::ostream& operator<<(std::ostream& os, Resource_Record const& rr) {
    os << "----------------\n" 
                << string(5, ' ') << "NAME: "; Parser::print_label_formatted_name(rr.name_, os); os << '\n'
                << string(5, ' ') << "TYPE: " << rr.type_ << '\n'
                << string(5, ' ') << "CLASS: " << rr.class_ << '\n'
                << string(5, ' ') << "TTL: " << std::dec << rr.ttl_  << '\n'
                << string(5, ' ') << "RDLENGTH: " << std::dec << rr.rdlength_ << '\n'
                << string(5, ' ') << "RDATA: ";

    switch (rr.type_) {
        case 0x2:
        case 0x5:
            Parser::print_label_formatted_name(rr.rdata_, os);
            break;
        case 0x1: {
            const char* sep = "";
            for (int i = 0; i < rr.rdlength_; i++) {
                os << sep  << std::to_string(static_cast<std::uint8_t>(rr.rdata_[i]));
                sep = ".";
            }
            break;
        }
        case 0x1c: { // iPv6
            const char* sep = "";
            for (int i = 0; i < rr.rdlength_; i += 2) {
                char temp[5] = {};
                std::uint16_t value = static_cast<std::uint16_t>(rr.rdata_[i]) << 8 | rr.rdata_[i+1];
                std::to_chars(temp, temp + 5, value, 16);
                os << sep << temp;
                sep = ":";
            }
            break;
        }
    }

    return os;
}

inline std::ostream& operator<<(std::ostream& os, const Question& q) {
    int pos = 0;
    auto str = q.qname_;
    os << string(5, ' ') << "QNAME: ";
    Parser::print_label_formatted_name(str, os);
    os << '\n';
    os << string(5, ' ') << "QTYPE: " << q.qtype_ << '\n';
    os << string(5, ' ') << "QCLASS: " << q.qclass_;
    return os;
}

#endif