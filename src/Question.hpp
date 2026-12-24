#ifndef QUESTION_HPP
#define QUESTION_HPP

#include <string>
#include <tuple>
#include <string>
#include "Utility.hpp"

struct Question {
    std::vector<std::uint8_t> qname_;
    uint16_t qtype_, qclass_;
    std::span<std::uint8_t> tld_;

    bool operator==(Question const&) const = default;

    auto get_tld() & {
        if (!tld_.empty())
            return tld_;
        std::span<std::uint8_t> tmp = qname_;
        int val = 0;
        while (tmp.front() != 0) {
            val = tmp.front();
            tld_ = tmp.subspan(0, val + 2); // val + 2 is the count. Counting from the index 0 a substring of length val+2 is desired
            tmp = tmp.subspan(val + 1);
        }
        return tld_;
    }

    void print(std::span<std::uint8_t> buffer, std::ostream& os) const {
        os << std::string(5, ' ') << "QNAME: ";
        print_labeled_string(buffer, qname_, 0, os);
        os << '\n';
        os << std::string(5, ' ') << "QTYPE: " << qtype_ << '\n';
        os << std::string(5, ' ') << "QCLASS: " << qclass_;
    }

    friend bool operator==(const Question& q1, const Question& q2) {
        return std::tie(q1.qname_, q1.qtype_, q1.qclass_) == std::tie(q2.qname_, q2.qtype_, q2.qclass_);
    }

    friend bool operator!=(const Question& q1, const Question& q2) {
        return !(q1 == q2);
    }
};

#endif