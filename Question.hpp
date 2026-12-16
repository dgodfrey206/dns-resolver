#ifndef QUESTION_HPP
#define QUESTION_HPP

#include <string>
#include <tuple>

struct Question {
    std::string qname_;
    uint16_t qtype_, qclass_;

    std::string_view get_tld() const {
        std::string_view name, tmp = qname_;
        int val = 0;
        while (tmp.front() != '0') {
            val = tmp.front() - '0';
            name = tmp.substr(1, val + 1);
            tmp.remove_prefix(val + 1);
        }
        name.remove_suffix(1);
        
        return name;
    }

    friend bool operator==(const Question& q1, const Question& q2) {
        return std::tie(q1.qname_, q1.qtype_, q1.qclass_) == std::tie(q2.qname_, q2.qtype_, q2.qclass_);
    }

    friend bool operator!=(const Question& q1, const Question& q2) {
        return !(q1 == q2);
    }
};

#endif