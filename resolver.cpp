#include <asio.hpp>
#include <iostream>
#include <string>
#include <ctime>
#include <iomanip>
#include <bits/stdc++.h>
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

struct Buffer : std::vector<std::uint8_t> {
    friend std::ostream& operator<<(std::ostream& os, Buffer const& buffer) {
        for (auto const& x : buffer) {
            os << x;
        }
        return os;
    }
};

inline constexpr auto HEADER_BLOCK_SIZE = 12;
inline constexpr auto DNS_PORT = 53;
inline constexpr std::string ROOT_NS_IP = "198.41.0.4";
udp::endpoint make_endpoint(std::string_view sv) {
    return udp::endpoint(asio::ip::make_address(sv), DNS_PORT);
}
udp::endpoint root_ns_endpoint = make_endpoint(ROOT_NS_IP);

struct Question {
    std::string qname_;
    uint16_t qtype_, qclass_;

    friend bool operator==(const Question& q1, const Question& q2) {
        return std::tie(q1.qname_, q1.qtype_, q1.qclass_) == std::tie(q2.qname_, q2.qtype_, q2.qclass_);
    }

    friend bool operator!=(const Question& q1, const Question& q2) {
        return !(q1 == q2);
    }

    friend std::ostream& operator<<(std::ostream& os, const Question& q) {
        std::copy(q.qname_.begin(), q.qname_.end(), std::ostream_iterator<Buffer::value_type>{os});
        os << q.qtype_ << q.qclass_;
        return os;
    }
};

struct Resource_Record {
    std::string name_;
    std::uint16_t type_, class_;
    int ttl_;
    std::uint16_t rdlength_;
    std::string rdata_;

    bool operator==(Question const& question) const {
        return std::tie(name_, type_, class_) == std::tie(question.qname_, question.qtype_, question.qclass_);
    }

    friend std::ostream& operator<<(std::ostream& os, Resource_Record const& rr) {
        return os << rr.name_ << htons(rr.type_) << htons(rr.class_) << htons(rr.ttl_) << htons(rr.rdlength_) << rr.rdata_;
    }
};

struct DNS_Packet {
    std::vector<std::uint8_t> get_buffer() const {
        std::vector<std::uint8_t> buffer;
        buffer.push_back((id >> 8) & 0xFF);
        buffer.push_back(id & 0xFF);
        buffer.push_back((flags >> 8) & 0xFF);
        buffer.push_back(flags & 0xFF);
        std::uint8_t a[] = {uint8_t((qdcount >> 8) & 0xFF), uint8_t(qdcount & 0xFF), uint8_t((ancount >> 8) & 0xFF), uint8_t(ancount & 0xFF), uint8_t((nscount >> 8) & 0xFF), uint8_t(nscount & 0xFF), uint8_t((arcount >> 8) & 0xFF), uint8_t(arcount & 0xFF)};
        std::copy(a, a + sizeof(a)/sizeof(std::uint8_t), std::back_inserter(buffer));
        for (auto const& question : questions) {
            std::copy(question.qname_.begin(), question.qname_.end(), back_inserter(buffer));
            buffer.push_back(((question.qtype_) >> 8) & 0xFF);
            buffer.push_back((question.qtype_) & 0xFF);
            buffer.push_back(((question.qclass_) >> 8) & 0xFF);
            buffer.push_back((question.qclass_) & 0xFF);
        }

        for (auto const& v : {answers, authority, additional}) {
            for (auto const& record : v) {
                std::copy(record.name_.begin(), record.name_.end(), back_inserter(buffer));

                buffer.push_back(((record.type_) >> 8) & 0xFF);
                buffer.push_back((record.type_) & 0xFF);

                buffer.push_back(((record.class_) >> 8) & 0xFF);
                buffer.push_back((record.class_) & 0xFF);

                buffer.push_back(((record.ttl_ >> 24) & 0xFF));
                buffer.push_back(((record.ttl_ >> 16) & 0xFF));
                buffer.push_back(((record.ttl_ >> 8) & 0xFF));
                buffer.push_back((record.ttl_) & 0xFF);

                buffer.push_back(((record.rdlength_) >> 8) & 0xFF);
                buffer.push_back((record.rdlength_) & 0xFF);

                std::copy(record.rdata_.begin(), record.rdata_.end(), back_inserter(buffer));
            }
        }
        return buffer;
    }

    bool has_referral() const {
        bool ans = (ancount == 0) && !(flags & 0x400) && !(flags & 0x000F);
        for (auto const& record : authority)
            if (record.type_ == 0x02)
                return ans;
        return false;
    }

    void clear() {
        qdcount = ancount = nscount = arcount = 0;
        questions.clear();
        answers.clear();
        authority.clear();
        additional.clear();
    }

    std::uint16_t id, flags;
    std::uint16_t qdcount, ancount, nscount, arcount;
    std::vector<Question> questions;
    std::vector<Resource_Record> answers, authority, additional;
};

struct Parser {
    static uint16_t consume_double_octet(std::span<uint8_t> buffer, int& cur) {
        uint16_t res = static_cast<std::uint16_t>(buffer[cur]) << 8 | buffer[cur + 1];
        cur += 2;
        return res;
    };

    template<class T>
    static int read_name(int cur, std::span<std::uint8_t> const& buf, T& name) {
        int pos = cur;
        while (buf[pos] != 0) {
            if ((buf[pos] & 0xc0) == 0xc0) {
                pos = (static_cast<uint16_t>(buf[pos] & ~0xc0) << 8) | buf[pos + 1];
            } else {
                name.push_back(buf[pos]);
                name.insert(name.end(), buf.begin() + pos + 1, buf.begin() + pos + 1 + buf[pos]);
                pos += buf[pos] + 1;
            }
        }
        return pos + 1;
    }

    static Resource_Record make_resource_record(std::span<std::uint8_t> buffer, int& cur) {
        Resource_Record res;
        std::string name, rdata;
        cur = read_name(cur, buffer, res.name_);
        res.type_ = consume_double_octet(buffer, cur);
        res.class_ = consume_double_octet(buffer, cur);
        res.ttl_ = consume_double_octet(buffer, cur);
        res.ttl_ = (res.ttl_ << 16) | consume_double_octet(buffer, cur);
        res.rdlength_ = consume_double_octet(buffer, cur);
        for (int i = 0; i < res.rdlength_; i++) {
            res.rdata_ += buffer[cur++];
        }
        return res;
    }
};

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

struct socketbuf : std::streambuf {
    socketbuf(asio::io_context& io_context, const udp::endpoint& p_endp) : socket(io_context), dest_endp(p_endp) {
        socket.open(udp::v4());
        setp(buffer.data(), buffer.data() + buffer.size());
    }

    int_type overflow(int_type c) override {
        std::size_t r = pptr() - pbase();
        std::size_t bytes_transmitted = socket.send_to(asio::buffer(buffer, r), dest_endp);
        if (bytes_transmitted <= 0) {
            return traits_type::eof();
        }

        pbump(-static_cast<int>(r));

        if (traits_type::eq_int_type(c, traits_type::eof())) {
            return traits_type::eof();
        }

        if (pbase() < pptr()) {
            *pptr() = traits_type::to_char_type(c);
            pbump(1);
        } else {
            bytes_transmitted = socket.send_to(asio::buffer(&c, 1), dest_endp);
            if (bytes_transmitted <= 0) {
                return traits_type::eof();
            }
        }
        return traits_type::not_eof(c);
    }

    int sync() override {
        return traits_type::eq_int_type(overflow(traits_type::eof()), traits_type::eof()) ? -1 : 0;
    }
private:
    udp::socket socket;
    udp::endpoint dest_endp;
    std::array<char_type, 1000> buffer{};
};

struct socketstream
    : std::ostream
    , private virtual socketbuf {
        socketstream(asio::io_context& io_context, const udp::endpoint& endpoint)
            : socketbuf(io_context, endpoint)
            , std::ostream(this)
    { }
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

    DNS_Packet parse_dns(std::span<std::uint8_t> buffer) {
        DNS_Packet packet;
        packet.id = static_cast<uint16_t>(buffer[0]) << 8 | buffer[1]; // the first and second byte make up the trans id
        packet.flags = static_cast<uint16_t>(buffer[2]) << 8 | buffer[3];
        
        int cur = sizeof(std::uint16_t) * 2; // skip id and flags

        auto consume_uint16_t = [&]() { return Parser::consume_double_octet(buffer, cur); };

        packet.qdcount = consume_uint16_t();
        packet.ancount = consume_uint16_t();
        packet.nscount = consume_uint16_t();
        packet.arcount = consume_uint16_t();

        for (auto i = 0; i < packet.qdcount; i++) {
            packet.questions.emplace_back();
            cur = Parser::read_name(HEADER_BLOCK_SIZE, buffer, packet.questions.back().qname_);
            packet.questions.back().qtype_ = consume_uint16_t();
            packet.questions.back().qclass_ = consume_uint16_t();
        }

        for (int i = 0; i < packet.ancount; i++)
            packet.answers.push_back(Parser::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.nscount; i++)
            packet.authority.push_back(Parser::make_resource_record(buffer, cur));
        for (int i = 0; i < packet.arcount; i++)
            packet.additional.push_back(Parser::make_resource_record(buffer, cur));
        return packet;
    }

    void handle_packet(std::span<std::uint8_t> buffer, size_t length, const udp::endpoint& client_endpoint) {
        std::cout << "Received " << length << " bytes from " << client_endpoint << "\n";

        DNS_Packet packet = parse_dns(buffer);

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

            auto resolver_socket = std::make_shared<asio::ip::udp::socket>(context);
            auto temp_buffer = temp.get_buffer();
            resolver_socket->open(udp::v4());
            upstream_query(resolver_socket, temp_buffer, temp.id, root_ns_endpoint);
        }
    }

    
    void upstream_query(std::shared_ptr<asio::ip::udp::socket> socket, std::vector<std::uint8_t> buffer, std::uint16_t id, const udp::endpoint& endpoint) {
        auto reply_buffer = std::make_shared<std::vector<std::uint8_t>>(4096);
        auto remote_endpoint = std::make_shared<asio::ip::udp::endpoint>();
        socket->async_send_to(asio::buffer(buffer), endpoint, [buffer](const asio::error_code& ec, std::size_t bytes) { LOG(ec.message()); });
        socket->async_receive_from(
            asio::buffer(*reply_buffer), *remote_endpoint,
            [this, socket, reply_buffer, id](const asio::error_code& error, size_t bytes_read) {
                if (!error && bytes_read > 0) {
                    std::cout << "Calling on_upstream_reply\n";
                    on_upstream_reply(socket, *reply_buffer, id);
                } else {
                    std::cerr << "Receive error: " << error.message() << "\n";
                }
            });
    }

    void on_upstream_reply(std::shared_ptr<asio::ip::udp::socket> socket, std::span<std::uint8_t> buffer, std::uint16_t id) {
        DNS_Packet packet = parse_dns(buffer);
        auto root = clients_.get_root_profile(id);
        cout << "on_upstream_reply:\n";
        if (packet.has_referral()) {
            cout << "on_upstream_reply: has referral is true\n";
            auto auths = packet.authority | std::views::filter([&](auto const& x) { return x.name_ == root->question_.qname_; }) | std::ranges::to<std::vector>();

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
                packet.id = tid();
                clients_.link_new_id(id, packet.id);
                packet.authority.clear();
                packet.additional.clear();
                upstream_query(socket, packet.get_buffer(), packet.id, make_endpoint(referral_record->rdata_));
            }
        } else {LOG("no referral");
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
