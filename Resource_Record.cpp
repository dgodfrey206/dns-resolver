#include "Resource_Record.hpp"
#include "Parser.hpp"

Resource_Record Resource_Record::make_resource_record(std::span<std::uint8_t> buffer, int& cur) {
    Resource_Record res;
    cur = Parser::read_name(cur, buffer, res.name_);
    res.type_ = Parser::consume_double_octet(buffer, cur);
    res.class_ = Parser::consume_double_octet(buffer, cur);
    res.ttl_ = Parser::consume_double_octet(buffer, cur);
    res.ttl_ = (res.ttl_ << 16) | Parser::consume_double_octet(buffer, cur);
    res.rdlength_ = Parser::consume_double_octet(buffer, cur);
    for (int i = 0; i < res.rdlength_; i++) {
        res.rdata_.push_back(buffer[cur++]);
    }
    return res;
}

void Resource_Record::print(std::span<std::uint8_t> buffer, std::ostream& os) const {
    os << "----------------\n" 
        << std::string(5, ' ') << "NAME: "; print_labeled_string(buffer, name_, 0, os); os << '\n'
        << std::string(5, ' ') << "TYPE: " << type_ << '\n'
        << std::string(5, ' ') << "CLASS: " << class_ << '\n'
        << std::string(5, ' ') << "TTL: " << std::dec << ttl_  << '\n'
        << std::string(5, ' ') << "RDLENGTH: " << std::dec << rdlength_ << '\n'
        << std::string(5, ' ') << "RDATA: ";

    switch (type_) {
        case 0x2:
        case 0x5:
            print_labeled_string(buffer, rdata_, 0, os);
            break;
        case 0x1: {
            const char* sep = "";
            for (int i = 0; i < rdlength_; i++) {
                os << sep  << std::to_string(static_cast<std::uint8_t>(rdata_[i]));
                sep = ".";
            }
            break;
        }
        case 0x1c: { // iPv6
            const char* sep = "";
            for (int i = 0; i < rdlength_; i += 2) {
                char temp[5] = {};
                std::uint16_t value = static_cast<std::uint16_t>(rdata_[i]) << 8 | rdata_[i+1];
                std::to_chars(temp, temp + 5, value, 16);
                os << sep << temp;
                sep = ":";
            }
            break;
        }
    }
}