#include <asio.hpp>
#include <iostream>
#include <string>
#include <ctime>
#include <iomanip>
#include <ranges>
#include <map>
#include <random>
#include "Parser.hpp"
#include "Resource_Record.hpp"
#include "Question.hpp"
#include "DNS_Packet.hpp"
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

struct Query {
    Query(Question const& q, std::uint16_t f)
        : question_(q), flags_(f) {}
        
    Question question_;
    std::uint16_t flags_;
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

class dns_resolver : public std::enable_shared_from_this<dns_resolver> {
public:
    dns_resolver(asio::io_context& context)
        : context_(context)
        , socket_(context, udp::endpoint(udp::v4(), 5053))
        , acceptor_(context, tcp::endpoint(tcp::v4(), 5053))
    {
        std::cout << "Server started!\n";
    }

    void start() {
        // UDP
        start_receive();
        // TCP
        start_tcp_connection([=, self=shared_from_this()](std::shared_ptr<tcp_connection> tcp_link, const asio::error_code& ec, std::size_t bytes_read) {
            auto packet = Parser::parse_dns(tcp_link->buffer_);
            if (!self->query_.contains(packet.id)) {
                self->reply_callback_[packet.id] = [=, self=shared_from_this()](BufferView view) {
                    self->send_client_message(tcp_link->socket, tcp_link->buffer_);
                };
            }
            self->handle_packet(packet);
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
        auto buffer = std::make_shared<std::vector<std::uint8_t>>(4096);
        auto remote_endpoint = std::make_shared<asio::ip::udp::endpoint>();
        
        socket_.async_receive_from(
            asio::buffer(*buffer), *remote_endpoint,
            [=, self=shared_from_this()](const asio::error_code& error, size_t bytes_read) {
                if (self->socket_.is_open()) {
                    self->start_receive();
                }
                
                if (!error && bytes_read > 0) {
                    std::cout << "UDP\n";
                    auto packet = Parser::parse_dns(*buffer, bytes_read);
                    // TC==1, which means the message is truncated and therefore TCP is needed to get the full packet
                    if (packet.flags & 0x200) {
                        auto tcp_link = tcp_connection::create(context_);
                        acceptor_.async_accept(tcp_link->socket_, [=, self=shared_from_this()](const asio::error_code& ec) {
                            if (!ec) {
                                // Get the full packet
                                asio::async_read(tcp_link->socket_, asio::buffer(*buffer), [=, self=shared_from_this()](const asio::error_code& ec, std::size_t bytes) {
                                    if (!ec && bytes > 0) {
                                        self->handle_packet(Parser::parse_dns(*buffer));
                                    }
                                });
                            }
                        });
                    } else {
                        if (!query_.contains(packet.id)) {
                            reply_callback_[packet.id] = [=, self=shared_from_this()](BufferView view) {
                                self->send_client_message(socket, view, *remote_endpoint);
                            };
                        }
                        self->handle_packet(packet);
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
                    asio::async_read(tcp_link->socket_, asio::buffer(&tcp_link->size_, 2),
                        [=](const std::error_code& ec, std::size_t) {
                            if (!ec) {
                                tcp_link->buffer_.resize(ntohs(tcp_link->size_));
                                asio::async_read(tcp_link->socket_, asio::buffer(tcp_link->buffer_),
                                [=, f=std::forward<F>(f)](const std::error_code& ec, std::size_t bytes_read) { decltype(f)(tcp_link, ec, bytes_read); });
                            }
                        });
                }
            });
    }

    void handle_packet(DNS_Packet& packet) {
        //cout << packet << endl;

        // QR=0 (query)
        if ((packet.flags & 0x8000) == 0) {
            if (!query.contains(packet.id)) {
                query_[packet.id] = std::make_shared<Query>(packet.questions.back(), packet.flags);
            }

            // fetch from cache, don't send to root server
            auto entry = packet.questions.back();
            if (cache_.find(entry) != cache_.end()) {
                std::cout << "Found entry in the cache!\n";
                auto payload = std::make_shared<std::vector<std::uint8_t>>(cache_[entry]);
                reply_callback_[packet.id]( payload );
                return;
            }

            // RD=0, abort if not found in cache
            if ((packet.flags & 0x0100) == 0) {
                return nullptr;
            }

            std::uint16_t new_id = tid();
            query_[new_id] = query_[packet.id];

            auto temp = DNS_Packet(packet);
            temp.id = new_id;
            temp.clear(0x7);

            // std::cout << "Sending this packet to root server: \n";
            // std::cout << temp << std::endl;
            upstream_query(std::make_shared<std::vector<std::uint8_t>>(temp.get_buffer()), root_ns_endpoint);
            return nullptr;
        } else {
            return on_upstream_reply(std::move(packet));
        }
    }

    
    void upstream_query(std::shared_ptr<std::vector<std::uint8_t>> buffer, const udp::endpoint& endpoint) {
        socket_.async_send_to(asio::buffer(*buffer), endpoint, [self=shared_from_this(), buffer](const asio::error_code& ec, std::size_t bytes) {
            if (ec || bytes == 0) {
                std::cerr << "Send error: " << ec.message() << '\n';
            }
         });

         start_receive();
    }

    void on_upstream_reply(DNS_Packet&& incoming_packet) {
        auto root = query_[incoming_packet.id];
        uint16_t flags = incoming_packet.flags;

        if (query_.find(incoming_packet.id) == query_.end()) {
            std::cout << "Packet ID not recognized. Ignoring...\n";
            return;
        }
        //std::cout << "Response:\n" << incoming_packet << std::endl;

        if (incoming_packet.has_referral()) {
            std::cout << "on_upstream_reply: has referral is true\n";
            auto auths = incoming_packet.authority | std::views::filter([&](auto const& x)
            {  return std::ranges::equal(x.name_, root->question_.qname_) || std::ranges::equal(x.name_, root->question_.get_tld()); }) | std::ranges::to<std::vector>();

            assert(auths.size() > 0);

            std::map<std::vector<std::uint8_t>, Resource_Record> map;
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
                auto query = incoming_packet.questions.back();
                auto new_packet = std::move(incoming_packet);
                new_packet.id = tid();
                new_packet.flags = 0;

                query_[new_packet.id] = query_[incoming_packet.id];

                new_packet.clear();
                new_packet.add_question(query);

                std::cout << "Sending this packet to " << Parser::get_readable_ip_address(referral_record->rdata_) << "\n";
                ///std::cout << new_packet << std::endl;

                auto data = referral_record->rdata_;
                auto payload = std::make_shared<std::vector<std::uint8_t>>(new_packet.get_buffer());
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
                    Resource_Record ans;
                    bool found = false;
                    for (auto const& x : incoming_packet.answers) {
                        if (std::ranges::equal(x.name_, root->question_.qname_) && x.type_ == root->question_.qtype_) {
                            ans = x;
                            found = true;
                            break;
                        }
                    }
                    if (found) {
                        outgoing_packet.add_record(ans, DNS_Packet::RecordType::ANSWER);
                        //std::cout << outgoing_packet << std::endl;
                        std::cout << "The IP address is: " << Parser::get_readable_ip_address(ans.rdata_) << std::endl;
                    } else {
                        std::cerr << "There's a problem\n";
                    }
                }
            }

            //std::cout << "Outgoing packet:\n" << outgoing_packet << std::endl;
            auto payload = std::make_shared<std::vector<std::uint8_t>>(outgoing_packet.get_buffer());
            cache_[root->question_] = *payload;
            reply_callback_[outgoing_packet.id]( payload );
        }
        return nullptr;
    }

    uint16_t tid() {
        std::random_device rd{};
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint16_t> distrib(0, (1 << 16) - 1);
        return distrib(gen);
    }

    asio::io_context& context_;
	asio::ip::udp::socket socket_;
    asio::ip::tcp::acceptor acceptor_;
    std::unordered_map<std::uint16_t, std::shared_ptr<Query>> query_;
    std::unordered_map<Question, std::vector<std::uint8_t>> cache_;
    std::unordered_map<std::uint16_t, std::function<void(BufferView)>> reply_callback_;

    struct tcp_connection : std::enable_shared_from_this<tcp_connection> {
        tcp_connection(asio::io_context& context) : socket_(context)
        {}

        static std::shared_ptr<tcp_connection> create(asio::io_context& context) {
            return std::make_shared<tcp_connection>(context);
        }

        void write(std::span<std::uint8_t> buffer) {
            asio::async_write(socket_, asio::buffer(buffer),
                [self=shared_from_this()](const asio::error_code, std::size_t) {});
        }

        std::size_t size_;
        std::vector<std::uint8_t> buffer_;
        tcp::socket socket_;
    };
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
