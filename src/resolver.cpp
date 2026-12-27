#include <asio.hpp>
#include <iostream>
#include <string>
#include <ctime>
#include <iomanip>
#include <ranges>
#include <map>
#include <random>
#include <chrono>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <stop_token>
#include <charconv>
#include "Parser.hpp"
#include "Resource_Record.hpp"
#include "Question.hpp"
#include "DNS_Packet.hpp"
#include "LRUCache.hpp"

using namespace std::chrono_literals;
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

using namespace std;

class dns_resolver : public std::enable_shared_from_this<dns_resolver> {
public:
    dns_resolver(asio::io_context& context, int port)
        : context_(context)
        , socket_(context, udp::endpoint(udp::v4(), port))
        , acceptor_(context, tcp::endpoint(tcp::v4(), port))
        , cache_(50)
    {
        std::cout << "Server started on port " << port << "!\n";
    }

    void start() {
        // UDP
        start_receive();
        // TCP
        start_tcp_connection([=, self=shared_from_this()](std::shared_ptr<tcp_connection> tcp_link) {
            auto packet = Parser::parse_dns(tcp_link->buffer_);
            if (!packet) {
                std::cerr << "Malformed packet. Ignoring..." << std::endl;
                return;
            }
            if (!self->query_chain_.contains(packet->id)) {
                self->reply_callback_[packet->id] = [=, self=self->shared_from_this()](std::shared_ptr<DNS_Packet> client_response) {
                    client_response->id = packet->id;
                    self->send_client_message(tcp_link->socket_, client_response->get_buffer(std::make_shared<Buffer>()));
                };
            }
            std::optional<std::shared_ptr<Buffer>> result;
            self->handle_packet(*packet, result);
            if (result) {
                self->send_client_message(tcp_link->socket_, *result);
            }
        });
    }
private:

    using Buffer = std::vector<std::uint8_t>;
    using BufferView = std::span<std::uint8_t>;

    void send_client_message(udp::socket& socket, std::shared_ptr<Buffer> payload, std::shared_ptr<udp::endpoint> endpoint) {
        std::cout << "Sending UDP payload!!!!\n";
        socket.async_send_to(asio::buffer(*payload), *endpoint, [=, self=shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
            if (ec || bytes <= 0) {
                std::cout << ec.message() << std::endl;
            } else {
                std::cout << "Sucessfully sent!\n";
            }
        });
    }

    void send_client_message(tcp::socket& socket, std::shared_ptr<Buffer> payload) {
        std::cout << "Sending TCP payload!!!!\n";
        asio::async_write(socket, asio::buffer(*payload), [=, self=shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
            if (ec || bytes <= 0) {
                std::cout << ec.message() << std::endl;
            }
        });
    }

    void start_receive() {
        auto buffer = std::make_shared<Buffer>(4096);
        auto remote_endpoint = std::make_shared<asio::ip::udp::endpoint>();
        
        socket_.async_receive_from(
            asio::buffer(*buffer), *remote_endpoint,
            [=, self=shared_from_this()](const asio::error_code& error, size_t bytes_read) {
                if (self->socket_.is_open()) {
                    self->start_receive();
                }
                
                if (!error && bytes_read > 0) {
                    auto packet = Parser::parse_dns(*buffer);

                    if (!packet) {
                        std::cerr << "Malformed packet. Ignoring..." << std::endl;
                        return;
                    }

                    // TC==1, which means the message is truncated and therefore TCP is needed to get the full packet
                    if (packet->flags & 0x200) {
                        auto tcp_link = tcp_connection::create(self->context_);
                        tcp::endpoint tcp_endpoint(remote_endpoint->address(), remote_endpoint->port());
                        tcp_link->socket_.async_connect(tcp_endpoint, [=, self=self->shared_from_this()](const asio::error_code& ec) {
                            if (!ec) {
                                auto previous_packet = self->query_chain_[packet->id];
                                auto prev_packet_heap = previous_packet->get_buffer(std::make_shared<Buffer>());
                                cout << "Previous packet:\n" << *previous_packet << endl;

                                // Get the full packet
                                tcp_link->async_write(*prev_packet_heap, [=, self=self->shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
                                    if (!ec && bytes) {
                                        tcp_link->async_read([=, self=self->shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
                                            if (!ec && bytes > 0) {
                                                std::optional<std::shared_ptr<Buffer>> result;
                                                self->handle_packet(*Parser::parse_dns(tcp_link->buffer_), result);
                                                if (result) {
                                                    self->send_client_message(tcp_link->socket_, *result);
                                                }
                                            }
                                        });
                                    }
                                });
                            }
                        });
                    } else {
                        if (!self->query_chain_.contains(packet->id)) {
                            self->reply_callback_[packet->id] = [=, self=self->shared_from_this()](std::shared_ptr<DNS_Packet> client_response) {
                                client_response->id = packet->id;
                                self->send_client_message(self->socket_, client_response->get_buffer(std::make_shared<Buffer>()), remote_endpoint);
                            };
                        }
                        std::optional<std::shared_ptr<Buffer>> result;
                        self->handle_packet(*packet, result);
                        if (result) {
                            self->send_client_message(self->socket_, *result, remote_endpoint);
                        }
                    }
                } else {
                    std::cerr << "Receive error: " << error.message() << "\n";
                }
            });
    }

    template<class F>
    void start_tcp_connection(F&& callback) {
        auto tcp_link = tcp_connection::create(context_);
        acceptor_.async_accept(tcp_link->socket_,
            [=, self=shared_from_this()](const asio::error_code& ec) {
                if (!ec) {
                    tcp_link->async_read([=, self=self->shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
                        if (!ec && bytes)
                            callback(tcp_link);
                    });
                }
            });
    }

    void handle_packet(DNS_Packet packet, std::optional<std::shared_ptr<Buffer>>& cached_result) {
        // QR=0 (query)
        if ((packet.flags & 0x8000) == 0) {
            append_packet(query_chain_[packet.id], std::make_shared<DNS_Packet>(packet));

            std::cout << "Received this query from a client:\n" << packet << endl;

            // fetch from cache, don't send to root server
            if (auto records = cache_.get(RRSet(*packet.question)); records) {
                std::cout << "Found entry in the cache!\n";
                auto result = std::make_shared<DNS_Packet>(packet);
                result->clear(0x7);
                result->ancount = records->get().size();
                result->answers = records->get();
                cached_result.emplace(result->get_buffer(std::make_shared<Buffer>()));
                return;
            }
            
            // RD=0, abort if not found in cache
            if ((packet.flags & 0x0100) == 0) {
                return;
            }

            auto new_packet = std::make_shared<DNS_Packet>(packet);
            new_packet->id = tid();
            new_packet->clear(0x7);
            new_packet->question->minimize_qname(packet.question.value(), new_packet->status);
            append_packet(query_chain_[packet.id], new_packet);

            std::cout << "Sending this packet to root server: \n";
            std::cout << *new_packet << std::endl;
            std::cout << "Sending upstream query\n";
            upstream_query(new_packet->get_buffer(std::make_shared<Buffer>()), root_ns_endpoint);
        } else {
            on_upstream_reply(std::move(packet));
        }
    }

    
    void upstream_query(std::shared_ptr<Buffer> buffer, const udp::endpoint& endpoint) {
        socket_.async_send_to(asio::buffer(*buffer), endpoint, [self=shared_from_this(), buffer](const asio::error_code& ec, std::size_t bytes) {
            if (ec || bytes == 0) {
                std::cerr << "Send error: " << ec.message() << '\n';
            } else {
                std::cout << "Sent " << bytes << " bytes to the next server\n";
            }
         });

         start_receive();
    }

    void on_upstream_reply(DNS_Packet&& incoming_packet) {
        cout << "on_upstream_reply first line\n";

        if (query_chain_.find(incoming_packet.id) == query_chain_.end()) {
            std::cout << "Packet ID not recognized. Ignoring...\n";
            return;
        }

        auto root = query_chain_[incoming_packet.id];
        while (root->prev_)
            root = root->prev_;
        
        auto root_question = *root->question;
        uint16_t flags = incoming_packet.flags;

        if (incoming_packet.has_referral()) {
            std::cout << "on_upstream_reply: has referral is true\n";
            auto auths = incoming_packet.authority | std::views::filter([&](auto const& x) { return std::ranges::equal(x.name_, incoming_packet.question->qname_); }) | std::ranges::to<std::vector>();

            assert(auths.size() > 0);

            std::map<Buffer, Resource_Record> map;
            for (auto const& record : auths) {
                map[record.rdata_] = record;
            }

            std::optional<Resource_Record> referral_record;
            for (auto const& add_record : incoming_packet.additional) {
                if (auto it = map.find(add_record.name_); it != map.end() && add_record.type_ == 0x1) {
                    referral_record = add_record;
                    break;
                }
            }

            if (referral_record) {
                std::cout << "Referral record found\n";
                auto query = *incoming_packet.question;
                auto new_packet = std::make_shared<DNS_Packet>(std::move(incoming_packet));
                new_packet->id = tid();
                new_packet->flags = 0;
                new_packet->status = query_chain_[incoming_packet.id]->status + 1;
                new_packet->clear();
                new_packet->add_question(query);
                new_packet->question->minimize_qname(root->question.value(), new_packet->status);

                append_packet(query_chain_[incoming_packet.id], new_packet);

                std::cout << "Sending this packet to " << Parser::get_readable_ip_address(referral_record->rdata_) << "\n";
                std::cout << *new_packet << std::endl;

                auto data = referral_record->rdata_;
                auto payload = new_packet->get_buffer(std::make_shared<Buffer>());
                if (data.size() == 4) {
                    std::array<std::uint8_t, 4> address;
                    std::copy(data.begin(), data.end(), address.begin());
                    upstream_query(payload, make_endpoint(asio::ip::address_v4(address)));
                } else {
                    std::array<std::uint8_t, 16> address;
                    std::copy(data.begin(), data.end(), address.begin());
                    upstream_query(payload, make_endpoint(asio::ip::address_v6(address)));
                }
            }
        } else {
            LOG("no referral. it could be the answer, or it could be an error");

            auto outgoing_packet = incoming_packet;
            outgoing_packet.flags |= (1 << 15);
            outgoing_packet.flags |= (incoming_packet.flags & 0x7800);
            outgoing_packet.flags |= (incoming_packet.flags & (1 << 8));
            outgoing_packet.flags |= (1 << 7);
            outgoing_packet.flags |= (incoming_packet.flags & 0xf);
            outgoing_packet.clear(0x7); // clear Answer, Additional, Authority

            if (incoming_packet.nscount > 0 && (flags & 0xf) == 0x3) { // RCODE=3, SOA
                std::optional<Resource_Record> soa;
                // find SOA
                for (auto const& auth : incoming_packet.authority) {
                    if (auth.type_ == 0x6) {
                        outgoing_packet.add_record(auth, DNS_Packet::RecordType::AUTHORITY);
                        break;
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
                    for (auto const& canonical : cnames) {
                        outgoing_packet.add_record(canonical, DNS_Packet::RecordType::ANSWER);
                    }
                } else {
                    std::vector<Resource_Record> records;
                    for (auto const& x : incoming_packet.answers) {
                        if (RRSet(x) == RRSet(root_question)) {
                            records.push_back(x);
                        }
                    }
                    if (!records.empty()) {
                        for (auto const& record : records) {
                            std::cout << "The IP address is: " << Parser::get_readable_ip_address(record.rdata_) << std::endl;
                            outgoing_packet.add_record(record, DNS_Packet::RecordType::ANSWER);
                        }
                        //std::cout << outgoing_packet << std::endl;
                        
                    } else {
                        std::cerr << "There's a problem\n";
                    }
                }
            }


            std::unordered_map<std::size_t, std::pair<std::vector<Resource_Record>, std::uint32_t>> grouped;
            for (auto const& answer : outgoing_packet.answers) {
                std::size_t key = RRSet(answer);
                auto& [records, min_ttl] = grouped.try_emplace(key, std::vector<Resource_Record>{}, answer.ttl_).first->second;
                records.push_back(answer);
                min_ttl = std::min(min_ttl, answer.ttl_);
            }

            for (auto& [key, entry] : grouped) {
                auto& [records, ttl] = entry;
                {
                    std::lock_guard<std::mutex> lock(mut_);
                    cache_.put(key, std::move(records));
                }

                waiters_[key] = std::jthread{[this, key, ttl](std::stop_token st) {
                    std::unique_lock<std::mutex> lock(mut_);
                    if (!cond_.wait_for(lock, st, std::chrono::seconds(ttl), [=] { return false; })) {
                        if (auto it = cache_.nodeMap.find(key); it != cache_.nodeMap.end()) {
                            cache_.remove(it->second);
                            delete it->second;
                            cache_.nodeMap.erase(it);
                        }
                    }
                }};
            }

            std::cout << "This packet has the answer\n";
            std::cout << outgoing_packet << std::endl;

            reply_callback_[root->id]( std::make_shared<DNS_Packet>(outgoing_packet) );
        }
    }

    uint16_t tid() {
        std::random_device rd{};
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint16_t> distrib(0, (1 << 16) - 1);
        return distrib(gen);
    }

    void append_packet(std::shared_ptr<DNS_Packet>& prevtail, std::shared_ptr<DNS_Packet> packet) {
        if (!prevtail)
            prevtail = packet;
        else
            packet->prev_ = prevtail;
        query_chain_[packet->id] = packet;
    }

    std::size_t RRSet(Question const& q) {
        return std::hash<Question>{}(q);
    }

    void update_ttl() {
        using Node = decltype(cache_)::Node;
        for (Node* cur = cache_.head; cur != nullptr; cur = cur->next) {
            
        }
    }

    asio::io_context& context_;
	asio::ip::udp::socket socket_;
    asio::ip::tcp::acceptor acceptor_;
    LRUCache<std::size_t, std::vector<Resource_Record>> cache_;
    std::unordered_map<std::uint16_t, std::function<void(std::shared_ptr<DNS_Packet>)>> reply_callback_;
    std::unordered_map<std::uint16_t, std::shared_ptr<DNS_Packet>> query_chain_;

    std::mutex mut_;
    std::condition_variable_any cond_;
    std::unordered_map<std::size_t, std::jthread> waiters_;

    struct tcp_connection : std::enable_shared_from_this<tcp_connection> {
    private:
        struct key{};
    public:
        using pointer = std::shared_ptr<tcp_connection>;

        tcp_connection(key, asio::io_context& context) : socket_(context)
        {}

        static pointer create(asio::io_context& context) {
            return std::make_shared<tcp_connection>(key{}, context);
        }

        template<class F>
        void async_write(BufferView buffer, F&& callback) {
            size_ = htons(buffer.size() * sizeof(typename BufferView::value_type));
            std::array<asio::const_buffer, 2> outgoing{ asio::buffer(&size_, 2), asio::buffer(buffer) };
            // Get the full packet
            asio::async_write(socket_, outgoing, [=, self=shared_from_this(), callback=std::forward<F>(callback)](const asio::error_code& ec, std::size_t bytes) {
                if (!ec && bytes) {
                    (callback)(ec, bytes);
                } else {
                    std::cerr << "tcp_conn: " << ec.message() << endl;
                }
            });
        }

        template<class F>
        void async_read(F&& callback) {
            auto byte_length = std::make_shared<std::uint16_t>();
            asio::async_read(socket_, asio::buffer(byte_length.get(), 2), [=, self=shared_from_this()](const std::error_code& ec, std::size_t bytes_read) {
                if (!ec && bytes_read > 0) {
                    self->buffer_.resize(ntohs(*byte_length));
                    asio::async_read(self->socket_, asio::buffer(self->buffer_), [=, self=self->shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
                        (callback)(ec, bytes);
                    });
                } else {
                    std::cerr << "tcp_conn read: " << ec.message() << endl;
                }
            });                                      
        }

        std::uint16_t size_;
        std::vector<std::uint8_t> buffer_;
        tcp::socket socket_;
    };
};

int main(int argc, char* argv[])
{
  if (argc < 2) {
    std::cerr << "./resolver [port]" << std::endl;
    return 0;
  }
  try
  {
    asio::io_context context{};
    int port;
    std::from_chars(argv[1], argv[1] + std::strlen(argv[1]), port);
    auto resolver = std::make_shared<dns_resolver>(context, port);
    resolver->start();
    context.run();
  }
  catch (std::exception& e) {
    std::cerr << "Exception message: " << e.what() << std::endl;
  }

  return 0;
}
