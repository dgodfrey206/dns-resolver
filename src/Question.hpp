#ifndef QUESTION_HPP
#define QUESTION_HPP

#include <string>
#include <tuple>
#include <string>
#include <span>
#include "Utility.hpp"

struct Question {
    std::vector<std::uint8_t> qname_;
    uint16_t qtype_, qclass_;
    std::vector<std::size_t> labels_;

    auto label_view(int i) const {
        if (i < 0) i += labels_.size();
        return std::span<std::uint8_t const>(qname_).subspan(labels_[i]);
    }

    void print(std::span<std::uint8_t> buffer, std::ostream& os) const {
        os << std::string(5, ' ') << "QNAME: ";
        print_labeled_string(buffer, qname_, 0, os);
        os << '\n';
        os << std::string(5, ' ') << "QTYPE: " << qtype_ << '\n';
        os << std::string(5, ' ') << "QCLASS: " << qclass_;
    }

    void minimize_qname(const Question& original_question, int status) {
        // QNAME Minimization
        int index = 0;
        if (status < (int)labels_.size())
            index = (-1 * status) - 1;
        if (index < -2)
            index = 0;
        auto miniq = original_question.label_view(index);
        qname_.resize(miniq.size());
        qname_.assign(miniq.begin(), miniq.end());
    }

    friend bool operator==(const Question& q1, const Question& q2) {
        return std::tie(q1.qname_, q1.qtype_, q1.qclass_) == std::tie(q2.qname_, q2.qtype_, q2.qclass_);
    }

    friend bool operator!=(const Question& q1, const Question& q2) {
        return !(q1 == q2);
    }
};

template<>
struct std::hash<Question> {
    std::size_t operator()(Question const& q) const {
        std::size_t s = 0;
        for (auto i{0uz}; i < q.qname_.size(); i++) {
            s ^= std::hash<std::uint8_t>()(q.qname_[i]);
        }
        s ^= std::hash<std::uint8_t>()(q.qtype_) ^ std::hash<std::uint8_t>()(q.qclass_);
        return s;
    }
};

#endif