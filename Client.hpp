#ifndef CLIENT_HPP
#define CLIENT_HPP

#include <asio.hpp>
#include <string>
#include <unordered_map>
#include <optional>
#include "Question.hpp"

using asio::ip::udp;

struct Profile {
    std::uint16_t id_;
    udp::endpoint endpoint_;
    Question question_;
    std::uint16_t flags_;
};


struct client_manager {
    client_manager() = default;

    void add_client(std::uint16_t id, const udp::endpoint& endpoint, const Question& question, std::uint16_t flags) {
        client_stub[id].id_ = id;
        client_stub[id].endpoint_ = endpoint;
        client_stub[id].question_ = question;
        client_stub[id].flags_    = flags;
    }

    void link_new_id(std::uint16_t orig_id, std::uint16_t next_id) {
        id_record[next_id] = orig_id;
    }

    std::optional<Profile> get_root_profile(std::uint16_t start_id) {
        auto res = get_root_id(start_id);
        if (res == start_id) {
            return std::nullopt;
        }
        return client_stub.at(res);
    }

    std::uint16_t get_root_id(std::uint16_t start_id) const {
        std::uint16_t client_id = start_id;
        while (id_record.find(client_id) != id_record.end())
            client_id = id_record.at(client_id);
        return client_id;
    }

    Profile get_profile(std::uint16_t id) const {
        std::cout << "get_profile\n";
        return client_stub.at(id);
    }
private:
    std::unordered_map<std::uint16_t, Profile> client_stub;
    std::unordered_map<std::uint16_t, std::uint16_t> id_record;
};

#endif