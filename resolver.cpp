#include <asio.hpp>
#include <iostream>
#include <string>
#include <ctime>
#include <iomanip>
#include <bits/stdc++.h>
#include "Parser.hpp"
#include "Resource_Record.hpp"
#include "Question.hpp"
#include "DNS_Packet.hpp"
using namespace std;
using asio::ip::tcp;
using asio::ip::udp;

/*

Packet Structure

+---------------------+
|       Header        |
+---------------------+
|       Question      |
+---------------------+
|       Answer        |
+---------------------+
|       Authority     |
+---------------------+
|       Additional    |
+---------------------+

Header

                                1  1  1  1  1  1
  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                       ID                      | 2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   Opcode |AA|TC|RD|RA| Z | RCODE           | 2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   QDCOUNT                     | 2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   ANCOUNT                     | 2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   NSCOUNT                     | 2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   ARCOUNT                     | 2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

Question Format
                                1  1  1  1  1  1
  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                                               |
/                   QNAME                       /
/                                               /
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   QTYPE                       |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   QCLASS                      |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

Answer/Authority/Additional Format

                              1  1  1  1  1  1
0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                                               |
/                                               /
/                    NAME                       /
|                                               |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    TYPE                       |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    CLASS                      |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                     TTL                       |
|                                               |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   RDLENGTH                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--|
/                    RDATA                      /
/                                               /
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+



*/

#define LOG(x) std::cout << __PRETTY_FUNCTION__ << ": " << x << endl

inline constexpr auto HEADER_BLOCK_SIZE = 12;
inline constexpr auto DNS_PORT = 53;
inline constexpr std::string ROOT_NS_IP = "198.41.0.4";
udp::endpoint make_endpoint(std::string_view sv) {
    return udp::endpoint(asio::ip::make_address(sv), DNS_PORT);
}
udp::endpoint root_ns_endpoint = make_endpoint(ROOT_NS_IP);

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

class dns_resolver {
public:
    dns_resolver(asio::io_context& io_context, uint16_t port)
        : context(io_context), socket_(context, asio::ip::udp::endpoint(asio::ip::udp::v4(), port))
    {
        std::cout << "Server started!\n";
        start_receive();
    }

private:
    void start_receive() {
        auto buffer = std::make_shared<std::vector<std::uint8_t>>(4096);
        auto remote_endpoint = std::make_shared<asio::ip::udp::endpoint>();

        socket_.async_receive_from(
            asio::buffer(*buffer), *remote_endpoint,
            [this, buffer, remote_endpoint](const asio::error_code& error, size_t bytes_read) {
                if (socket_.is_open()) {
                    start_receive();
                }

                if (!error && bytes_read > 0) {
                    handle_packet(*buffer, bytes_read, *remote_endpoint);
                } else {
                    std::cerr << "Receive error: " << error.message() << "\n";
                }
            });
    }

    void handle_packet(std::span<std::uint8_t> buffer, size_t length, const udp::endpoint& client_endpoint) {
        std::cout << "Received " << length << " bytes from " << client_endpoint << "\n";

        DNS_Packet packet = Parser::parse_dns(buffer);
        cout << packet << endl;

        // QR=0 (query)
        if ((packet.flags & 0x8000) == 0) {
            std::cout << "Query\n";
            clients_.add_client(packet.id, client_endpoint, packet.questions.back(), packet.flags);

            // RA=1
            if (packet.flags & 0x1000) {
                // fetch from cache, don't send to root server
                // but we can't right now, so just continue
            }

            std::uint16_t new_id = tid();
            clients_.link_new_id(packet.id, new_id);

            auto temp = DNS_Packet(packet);
            temp.id = new_id;
            temp.answers.clear();
            temp.authority.clear();
            temp.additional.clear();

            std::cout << "Sending this packet to root server: \n";
            std::cout << temp << endl;

            auto resolver_socket = std::make_shared<asio::ip::udp::socket>(context);
            auto temp_buffer = temp.get_buffer();
            resolver_socket->open(udp::v4());
            upstream_query(resolver_socket, temp_buffer, temp.id, root_ns_endpoint);
        }
    }

    
    void upstream_query(std::shared_ptr<asio::ip::udp::socket> socket, std::vector<std::uint8_t> buffer, std::uint16_t id, const udp::endpoint& endpoint) {
        auto reply_buffer = std::make_shared<std::vector<std::uint8_t>>(4096);
        auto remote_endpoint = std::make_shared<asio::ip::udp::endpoint>();
        socket->async_send_to(asio::buffer(buffer), endpoint, [this, id, socket, reply_buffer, remote_endpoint](const asio::error_code& ec, std::size_t bytes) {
            if (!ec && bytes > 0) {
                socket->async_receive_from(asio::buffer(*reply_buffer), *remote_endpoint,
                [this, socket, reply_buffer, id](const asio::error_code& error, size_t bytes_read) {
                    if (!error && bytes_read > 0) {
                        std::cout << "Calling on_upstream_reply\n";
                        on_upstream_reply(socket, *reply_buffer, id);
                    } else {
                        std::cerr << "Receive error: " << error.message() << "\n";
                    }
                });
            }
         });
    }

    void on_upstream_reply(std::shared_ptr<asio::ip::udp::socket> socket, std::span<std::uint8_t> buffer, std::uint16_t id) {
        DNS_Packet packet = Parser::parse_dns(buffer);
        auto root = clients_.get_root_profile(id);
        cout << "Response from root server:\n";
        //cout << packet << endl;
        cout<<root->question_.qname_<<endl;
        cout<<packet.questions.size()<<endl;

        if (packet.has_referral()) {
            cout << "on_upstream_reply: has referral is true\n";
            auto auths = packet.authority | std::views::filter([&](auto const& x)
            {  return x.name_ == root->question_.qname_ || x.name_ == root->question_.get_tld(); }) | std::ranges::to<std::vector>();

            assert(auths.size() > 0);

            std::unordered_map<std::string_view, Resource_Record> map;
            for (auto const& record : auths)
                map[record.rdata_] = record;

            std::optional<Resource_Record> referral_record;
            for (auto const& add_record : packet.additional) {
                if (auto it = map.find(add_record.name_); it != map.end()) {
                    referral_record = it->second;
                    break;
                }
            }

            if (referral_record) {
                std::cout << "Referral record found\n";
                packet.id = tid();
                clients_.link_new_id(id, packet.id);
                packet.authority.clear();
                packet.additional.clear();
                upstream_query(socket, packet.get_buffer(), packet.id, make_endpoint(referral_record->rdata_));
            }
        } else {
            LOG("no referral");
            //std::cout << packet;
            auto cname_records = packet.answers | std::views::filter([&](auto const& x) { return x.type_ == 0x05; })
                                                | std::ranges::to<std::vector>();
            
            std::unordered_map<std::string_view, Resource_Record> cname_map;
            for (auto const& r : cname_records) cname_map[r.name_] = r;

            Resource_Record target_record;
            std::string_view target_name = root->question_.qname_;

            for (int i = 0; i < 10 && cname_map.contains(target_name); i++) {
                target_record = cname_map[target_name];
                target_name = target_record.name_;
            }

            auto target_records = packet.answers | std::views::filter([&](Resource_Record const& x)
                    { return std::tie(x.name_, x.class_, x.type_) == std::tie(target_name, root->question_.qclass_, root->question_.qtype_); })
                                                | std::ranges::to<std::vector>();

            asio::ip::udp::socket reply_socket(context);
            if (!target_records.empty()) {
                
                DNS_Packet response_packet{ root->id_, static_cast<std::uint16_t>(root->flags_ | 0x8080) };
                response_packet.questions.push_back(root->question_);
                response_packet.qdcount = 1;
                response_packet.ancount = 1 + cname_records.size();
                response_packet.answers.push_back(target_records[0]);
                response_packet.answers.insert(response_packet.answers.end(), cname_records.begin(), cname_records.end());
                reply_socket.async_send_to(asio::buffer(response_packet.get_buffer()), root->endpoint_, [](const asio::error_code, std::size_t) {}); // send response using one of the target_records and all of the cname records
            } else {
                if (cname_records.empty()) {
                    // there might be other records to check
                    return;
                }
                // there are no records matching the client's request, but there are cname records that form a chain, the last of which
                // is the domain we need. Use this domain (in target_name) to do another search for the record.
                DNS_Packet response_packet{ tid(), 0x0000 };
                response_packet.questions.push_back({ target_record.rdata_, target_record.type_, target_record.class_ });
                response_packet.qdcount = 1;

                clients_.link_new_id(id, response_packet.id);
                reply_socket.async_send_to(asio::buffer(response_packet.get_buffer()), root_ns_endpoint, [](const asio::error_code&, std::size_t){});
                //send_query(id, target_record, make_endpoint(target_name)); // send query to the root nameserver with target_name as the endpoint
            }
        }
    }

    uint16_t tid() {
        std::random_device rd{};
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint16_t> distrib(0, (1 << 16) - 1);
        return distrib(gen);
    }

    asio::io_context& context;
	asio::ip::udp::socket socket_;
    client_manager clients_;
};

int main()
{
  try
  {
    asio::io_context io_context;
    dns_resolver dns(io_context, 8080);
    io_context.run();

    /*std::vector<std::uint8_t> buffer(2, 0);
    uint8_t x = 0x80;
    buffer[1] = 0x01;
    memcpy(&buffer[0], &x, sizeof(x));
    uint16_t flags = static_cast<uint16_t>(buffer[0]) << 8 | buffer[1];
    std::cout << std::bitset<16>(flags) << endl;
    // buffer[0] = 00000000
    // buffer[1] = 10000000
    */
  }
  catch (std::exception& e) {
    std::cerr << "Exception message: " << e.what() << std::endl;
  }

  return 0;
}
