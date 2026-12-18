#ifndef RESOURCE_RECORD_HPP
#define RESOURCE_RECORD_HPP

#include <string>
#include "Question.hpp"

struct Resource_Record {
    std::vector<std::uint8_t> name_;
    std::uint16_t type_, class_;
    unsigned int ttl_;
    std::uint16_t rdlength_;
    std::vector<std::uint8_t> rdata_;

    bool operator==(Question const& question) const {
        return std::tie(name_, type_, class_) == std::tie(question.qname_, question.qtype_, question.qclass_);
    }
};

#endif