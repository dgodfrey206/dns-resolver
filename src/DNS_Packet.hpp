#ifndef DNS_PACKET_HPP
#define DNS_PACKET_HPP

#include <vector>
#include <iostream>
#include <algorithm>
#include <functional>
#include <bitset>
#include "Question.hpp"
#include "Resource_Record.hpp"

using Buffer = std::vector<std::uint8_t>;

struct DNS_Packet {
    DNS_Packet() {
        question.emplace();
    }

    auto get_buffer(std::shared_ptr<Buffer> bufferParam = std::make_shared<Buffer>()) const {
        std::vector<std::uint8_t>& buffer = *bufferParam;

        auto push_bytes = [&](auto... xs) {
            ([&](auto x) {
                static_assert(std::is_integral_v<decltype(x)>);
                for (int i = sizeof(x) - 1; i >= 0; i--)
                    buffer.push_back((x >> (i * 8)) & 0xff);
            }(xs), ...);
        };
    
        push_bytes(id, flags, qdcount, ancount, nscount, arcount);

        std::copy(question->qname_.begin(), question->qname_.end(), back_inserter(buffer));
        push_bytes(question->qtype_, question->qclass_);

        for (auto const& v : {answers, authority, additional}) {
            for (auto const& record : v) {
                std::copy(record.name_.begin(), record.name_.end(), back_inserter(buffer));
                push_bytes(record.type_, record.class_, record.ttl_, record.rdlength_);
                std::copy(record.rdata_.begin(), record.rdata_.end(), back_inserter(buffer));
            }
        }
        return bufferParam;
    }

    bool has_referral() const {
        bool ans = (ancount == 0) && !(flags & 0x400) && !(flags & 0x000F);
        for (auto const& record : authority)
            if (record.type_ == 0x02)
                return ans;
        return false;
    }

    enum class RecordType {
        ANSWER,
        AUTHORITY,
        ADDITIONAL
    };

    enum {
        AWAITING_ROOT_RESPONSE,
        AWAITING_TLD_RESPONSE,
        AWAITING_AUTH_RESPONSE
    };

    void add_question(Question const& question) {
        this->question.emplace(question);
        qdcount = 1;
    }

    void add_record(Resource_Record const& record, RecordType type) {
        switch (type) {
        case RecordType::ANSWER: 
            answers.push_back(record);
            ancount++;
            break;
        case RecordType::AUTHORITY:
            authority.push_back(record);
            nscount++;
            break;
        case RecordType::ADDITIONAL:
            additional.push_back(record);
            arcount++;
            break;
        }
    }

    void clear(uint8_t mask = 0xf) {
        std::pair<std::reference_wrapper<std::vector<Resource_Record>>, std::reference_wrapper<std::uint16_t>> arr[] = {
            std::make_pair(std::ref(answers), std::ref(ancount)),
            std::make_pair(std::ref(authority), std::ref(nscount)),
            std::make_pair(std::ref(additional), std::ref(arcount))
        };

        if (mask & (1 << 3)) {
            question.reset();
            qdcount = 0;
        }

        for (int i = 2; i >= 0; i--) {
            if (mask & (1 << i)) {
                arr[i].first.get().clear();
                arr[i].second.get() = 0;
            }
        }
    }

    friend std::ostream& operator<<(std::ostream& os, DNS_Packet const& packet) {
        os << "ID: " << std::dec << packet.id << "\nFlags: " << std::bitset<16>(packet.flags) << '\n';
        os << "QDCOUNT: "   << std::dec << packet.qdcount
           << "\nANCOUNT: " << std::dec << packet.ancount
           << "\nNSCOUNT: " << std::dec << packet.nscount
           << "\nARCOUNT: " << std::dec << packet.arcount << '\n';
        auto buffer = *packet.get_buffer();
        if (packet.qdcount) {
            os << "Start Question:\n";
            packet.question->print(buffer, os);
            os << '\n';
        } else os << "No Question Section\n";
        if (packet.ancount) {
            os << "Start Answers:\n";
            for (auto const& s : packet.answers) {
                s.print(buffer, os);
                os << '\n';
            }
        } else os << "No Answer Section\n";
        if (packet.nscount) {
            os << "Start Authority:\n";
            for (auto const& s : packet.authority) {
                s.print(buffer, os);
                os << '\n';
            }
        } else os << "No Authority Section\n";
        if (packet.arcount) {
            os << "Start Additional:\n";
            for (auto const& s : packet.additional) {
                s.print(buffer, os);
                os << '\n';
            }
        } else os << "No Additional Section";
        return os;
    }

    std::uint16_t id, flags;
    std::uint16_t qdcount, ancount, nscount, arcount;
    std::optional<Question> question;
    std::vector<Resource_Record> answers, authority, additional;
    int status{AWAITING_ROOT_RESPONSE};

    std::shared_ptr<DNS_Packet> prev_ = nullptr;
};

#endif