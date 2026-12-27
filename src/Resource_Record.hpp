#ifndef RESOURCE_RECORD_HPP
#define RESOURCE_RECORD_HPP

#include <string>
#include "Question.hpp"
#include "Utility.hpp"

struct Resource_Record {
    std::vector<std::uint8_t> name_;
    std::uint16_t type_, class_;
    unsigned int ttl_;
    std::uint16_t rdlength_;
    std::vector<std::uint8_t> rdata_;

    static Resource_Record make_resource_record(std::span<std::uint8_t> buffer, int& cur);
    void print(std::span<std::uint8_t> buffer, std::ostream& os) const;

    operator Question() const;
};

#endif