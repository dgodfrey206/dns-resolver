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
#include "Client.hpp"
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
|QR|   OPCODE |AA|TC|RD|RA| Z | RCODE           | 2 bytes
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

class dns_resolver : public std::enable_shared_from_this<dns_resolver> {
public:
    dns_resolver(asio::io_context& context) : socket_(context, udp::endpoint(udp::v4(), 5053))
    {
        std::cout << "Server started!\n";
    }

    void start() {
        start_receive();
    }
private:

    struct Query {
        Query(Question const& q, std::uint16_t f, udp::endpoint e)
            : question_(q)
            , flags_(f)
            , endpoint_(e) {}
            
        Question question_;
        std::uint16_t flags_;
        udp::endpoint endpoint_;
    };

    void start_receive() {
        
        auto buffer = std::make_shared<std::vector<std::uint8_t>>(4096);
        auto remote_endpoint = std::make_shared<asio::ip::udp::endpoint>();
        
        socket_.async_receive_from(
            asio::buffer(*buffer), *remote_endpoint,
            [=, self=shared_from_this()](const asio::error_code& error, size_t bytes_read) {
                if (self->socket_.is_open()) {
                    self->start_receive();
                }
                
                if (!error && bytes_read > 0) {
                    self->handle_packet(*buffer, bytes_read, *remote_endpoint);
                } else {
                    std::cerr << "Receive error: " << error.message() << "\n";
                }
            });
    }

    void handle_packet(std::span<std::uint8_t> buffer, size_t length, const udp::endpoint& client_endpoint) {
        std::cout << "Received " << length << " bytes from " << client_endpoint << "\n";

        DNS_Packet packet = Parser::parse_dns(buffer);
        //cout << packet << endl;

        // QR=0 (query)
        if ((packet.flags & 0x8000) == 0) {
            requests_[packet.id] = std::make_shared<Query>(packet.questions.back(), packet.flags, client_endpoint);

            // RA=1
            if (packet.flags & 0x1000) {
                // fetch from cache, don't send to root server
                // but we can't right now, so just continue
            }

            std::uint16_t new_id = tid();
            requests_[new_id] = requests_[packet.id];

            auto temp = DNS_Packet(packet);
            temp.id = new_id;
            temp.answers.clear();
            temp.authority.clear();
            temp.additional.clear();

            auto outgoing_buffer = std::make_shared<std::vector<std::uint8_t>>(temp.get_buffer());

            //std::cout << "Sending this packet to root server: \n";
            //std::cout << temp << endl;
            upstream_query(*outgoing_buffer, root_ns_endpoint);
        } else {
            on_upstream_reply(socket_, buffer, packet);
        }
    }

    
    void upstream_query(const std::vector<std::uint8_t>& buffer, const udp::endpoint& endpoint) {
        socket_.async_send_to(asio::buffer(buffer), endpoint, [self=shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
            if (ec || bytes == 0) {
                std::cerr << "Send error: " << ec.message() << '\n';
            }
         });

         start_receive();
    }

    void on_upstream_reply(const asio::ip::udp::socket& socket, std::span<std::uint8_t> buffer, DNS_Packet& incoming_packet) {
        auto root = requests_[incoming_packet.id];
        uint16_t flags = incoming_packet.flags;
        cout << "Response:\n" << incoming_packet << endl;

        if (incoming_packet.has_referral()) {
            cout << "on_upstream_reply: has referral is true\n";
            auto auths = incoming_packet.authority | std::views::filter([&](auto const& x)
            {  return std::ranges::equal(x.name_, root->question_.qname_) || std::ranges::equal(x.name_, root->question_.get_tld()); }) | std::ranges::to<std::vector>();

            assert(auths.size() > 0);

            auto buffer = incoming_packet.get_buffer();

            std::map<std::vector<std::uint8_t>, Resource_Record> map;
            for (auto const& record : auths) {
                std::vector<std::uint8_t> data;
                unpack_labeled_string(buffer, record.rdata_, 0, std::back_inserter(data), false);
                map[data] = record;
            }

            std::optional<Resource_Record> referral_record;
            for (auto const& add_record : incoming_packet.additional) {
                std::vector<std::uint8_t> data;
                unpack_labeled_string(buffer, add_record.name_, 0, std::back_inserter(data), false);

                if (auto it = map.find(data); it != map.end() && add_record.type_ == 0x1) {
                    referral_record = add_record;
                    break;
                }
            }

            if (referral_record) {
                std::cout << "Referral record found\n";
                auto query = incoming_packet.questions.back();
                auto new_packet = std::move(incoming_packet);
                new_packet.id = tid();
                new_packet.flags = 0;

                requests_[new_packet.id] = requests_[incoming_packet.id];

                new_packet.clear();
                new_packet.add_question(query);

                cout << "Sending this packet to " << Parser::get_readable_ipv4(referral_record->rdata_) << "\n";
                cout << new_packet << endl;

                auto data = referral_record->rdata_;
                if (data.size() == 4) {
                    std::array<std::uint8_t, 4> address;
                    std::copy(data.begin(), data.end(), address.begin());
                    upstream_query(new_packet.get_buffer(), make_endpoint(asio::ip::address_v4(address)));
                } else {
                    std::array<std::uint8_t, 16> address;
                    std::copy(data.begin(), data.end(), address.begin());
                    upstream_query(new_packet.get_buffer(), make_endpoint(asio::ip::address_v6(address)));
                }
            }
        } else {
            LOG("no referral. it could be the answer");

            auto outgoing_packet = incoming_packet;
            outgoing_packet.clear(0x7); // clear Answer, Additional, Authority

            if (incoming_packet.nscount > 0) {
                if ((flags & 0xf) == 0x3) { // RCODE=3, SOA
                    std::optional<Resource_Record> soa;
                    // find SOA
                    for (auto& a : incoming_packet.authority) {
                        if (a.type_ == 0x6) {
                            unpack_resource_record(buffer, a);
                            outgoing_packet.add_record(a, DNS_Packet::RecordType::AUTHORITY);
                            break;
                        }
                    }
                }
            }

            if (incoming_packet.ancount > 0) {
                std::vector<Resource_Record> cnames;
                // find cnames
                for (auto const& canonical : incoming_packet.answers) {
                    if (canonical.type_ == 0x05) {
                       cnames.push_back(canonical);
                    }
                }
                if ((flags & 0xf) == 0x3) { // RCODE=3, CNAME chain
                    for (auto& canonical : cnames) {
                        unpack_resource_record(buffer, canonical);
                        outgoing_packet.add_record(canonical, DNS_Packet::RecordType::ANSWER);
                    }
                } else {
                    Resource_Record ans;
                    bool found = false;
                    for (auto const& x : incoming_packet.answers) {
                        if (x.type_ == 0x01) {
                            ans = x;
                            found = true;
                            break;
                        }
                    }
                    if (found) {
                        outgoing_packet.add_record(ans, DNS_Packet::RecordType::ANSWER);

                        cout << outgoing_packet << endl;

                        cout << "The IP address is: " << Parser::get_readable_ipv4(ans.rdata_) << endl;
                    } else {
                        std::cerr << "There's a problem\n";
                    }
                }
            }

            cout << "Outgoing packet:\n";
            cout << outgoing_packet << endl;
            socket_.async_send_to(asio::buffer(outgoing_packet.get_buffer()), root->endpoint_, [](const asio::error_code& ec, std::size_t bytes) {
                if (ec || bytes <= 0) {
                    cout << ec.message() << endl;
                }
            });
            
            /*//auto cname_records = incoming_packet.answers | std::views::filter([&](auto const& x) { return x.type_ == 0x05; })
                                                | std::ranges::to<std::vector>();
            
            std::map<std::vector<std::uint8_t>, Resource_Record> cname_map;
            for (auto const& a : incoming_packet.answers[i]) {
                if (a.type_ == 0x05) {
                    cname_map[a.name_] = r;
                }
            }

            //for (auto const& r : cname_records) cname_map[r.name_] = r;

            Resource_Record target_record;
            auto target_name = root->question_.qname_;

            for (int i = 0; i < 10 && cname_map.contains(target_name); i++) {
                target_record = cname_map[target_name];
                target_name = target_record.name_;
            }

            auto target_records = incoming_packet.answers | std::views::filter([&](Resource_Record const& x)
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

                clients_.link_new_id(incoming_packet.id, response_packet.id);
                reply_socket.async_send_to(asio::buffer(response_packet.get_buffer()), root_ns_endpoint, [](const asio::error_code&, std::size_t){});
                //send_query(id, target_record, make_endpoint(target_name)); // send query to the root nameserver with target_name as the endpoint
            }*/
        }
    }

    uint16_t tid() {
        std::random_device rd{};
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint16_t> distrib(0, (1 << 16) - 1);
        return distrib(gen);
    }

	asio::ip::udp::socket socket_;
    std::unordered_map<std::uint16_t, std::shared_ptr<Query>> requests_;
};

int main()
{
  try
  {
    
    asio::io_context context{};
    auto resolver = std::make_shared<dns_resolver>(context);
    resolver->start();
    context.run();
  }
  catch (std::exception& e) {
    std::cerr << "Exception message: " << e.what() << std::endl;
  }

  return 0;
}
