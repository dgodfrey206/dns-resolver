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
udp::endpoint root_ns_endpoint = udp::endpoint(asio::ip::make_address(ROOT_NS_IP), DNS_PORT);

struct Question {
    std::string qname;
    uint16_t qtype, qclass;

    friend bool operator==(const Question& q1, const Question& q2) {
        return std::tie(q1.qname, q1.qtype, q1.qclass) == std::tie(q2.qname, q2.qtype, q2.qclass);
    }

    friend bool operator!=(const Question& q1, const Question& q2) {
        return !(q1 == q2);
    }

    friend std::ostream& operator<<(std::ostream& os, const Question& q) {
        std::copy(q.qname.begin(), q.qname.end(), std::ostream_iterator<Buffer::value_type>{os});
        os << q.qtype << q.qclass;
        return os;
    }
};

struct Resource_Record {
    std::string name;
    std::uint16_t type, class_;
    int ttl;
    std::uint16_t rdlength;
    std::string rdata;

    bool operator==(Question const& question) const {
        return std::tie(name, type, class_) == std::tie(question.qname, question.qtype, question.qclass);
    }

    friend std::ostream& operator<<(std::ostream& os, Resource_Record const& rr) {
        return os << rr.name << rr.type << rr.class_ << rr.ttl << rr.rdlength << rr.rdata;
    }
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
        cur = read_name(cur, buffer, res.name);
        res.type = consume_double_octet(buffer, cur);
        res.class_ = consume_double_octet(buffer, cur);
        res.ttl = consume_double_octet(buffer, cur);
        res.ttl = (res.ttl << 16) | consume_double_octet(buffer, cur);
        res.rdlength = consume_double_octet(buffer, cur);
        for (int i = 0; i < res.rdlength; i++) {
            res.rdata += buffer[cur++];
        }
        return res;
    }
};

struct Profile {
    udp::endpoint endpoint_;
    Question question_;
    std::uint16_t flags_;
};


struct client_manager {
    client_manager() = default;

    void add_client(std::uint16_t id, const udp::endpoint& endpoint, const Question& question, std::uint16_t flags) {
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

        if (!traits_type::eq_int_type(c, traits_type::eof())) {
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
        return traits_type::eof();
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

        uint16_t id = static_cast<uint16_t>(buffer[0]) << 8 | buffer[1]; // the first and second byte make up the trans id
        uint16_t flags = static_cast<uint16_t>(buffer[2]) << 8 | buffer[3];

        /*
        uint8_t QR =     buffer[2] >> 7; // the flags start on the 3rd byte
        uint8_t AA =     (buffer[2] >> 2) & 1; // authoritative answer
        uint8_t OPCODE = (buffer[2] >> 3) & 1;
        uint8_t RD =     buffer[2] & 1;
        uint8_t RA =     buffer[3] >> 7;*/
        
        int cur = 4;

        std::unique_ptr<socketstream> socketstr;

        auto consume_uint16_t = [&]() { return Parser::consume_double_octet(buffer, cur); };

        uint16_t qdcount = consume_uint16_t();
        uint16_t ancount = consume_uint16_t();
        uint16_t nscount = consume_uint16_t();
        uint16_t arcount = consume_uint16_t();

        std::string qname_;
        uint16_t qtype_, qclass_;
        for (auto i = 0; i < qdcount; i++) {
            qname_.clear();
            cur = Parser::read_name(HEADER_BLOCK_SIZE, buffer, qname_);
            qtype_ = consume_uint16_t();
            qclass_ = consume_uint16_t();
        }

        // QR=1 (query)
        if (flags & 0x8000) {
            clients_.add_client(id, client_endpoint, Question{qname_, qtype_, qclass_}, flags);

            // RA=1
            if (flags & 0x100) {
                // fetch from cache, don't send to root server
                // but we can't right now, so just continue
            }

            std::uint16_t new_id = tid();
            clients_.link_new_id(id, new_id);

            socketstr = std::make_unique<socketstream>(context, make_endpoint(ROOT_NS_IP));

            *socketstr << new_id
                       << 0x0000
                       << 0x0000
                       << 0x0000
                       << 0x0000
                       << 0x0000
                       << qname_
                       << 0x0001
                       << 0x0001;
        } else {
            auto root = clients_.get_root_profile(id);

            // if QTYPE, QCLASS, QTYPE do not match the client, abort
            if ( !(clients_.get_profile(id).question_ == Question{qname_, qtype_, qclass_}) ) {
                std::cerr << "Cannot verify identity\n";
                return;
            }

            auto pick_random_record = [](std::span<Resource_Record> s) {
                std::random_device rd;
                std::mt19937 g(rd());
                std::uniform_int_distribution<> dist(0, s.size() - 1);
                return s[dist(g)];
            };

            if (ancount) {
                // collect CNAME records, walk the chain until you end up with an A record
                // in the response, include the CNAME chain and all the A records that match client's request

                // check Answer for the IP Address
                std::vector<Resource_Record> answer_records;
                for (int i = 0; i < ancount; i++) {
                    answer_records.push_back(Parser::make_resource_record(buffer, cur));
                }
                
                auto cname_records = answer_records | std::views::filter([&](auto const& x) { return x.type & 0x05; })
                                                    | std::ranges::to<std::vector>();
                
                std::unordered_map<std::string_view, Resource_Record> cname_map;
                for (auto const& r : cname_records) cname_map[r.name] = r;

                Resource_Record target_record;
                std::string_view target_name = root->question_.qname;

                for (int i = 0; i < 10 && cname_map.contains(target_name); i++) {
                    target_record = cname_map[target_name];
                    target_name = target_record.name;
                }

                auto target_records = answer_records | std::views::filter([&](Resource_Record const& x)
                        { return std::tie(x.name, x.class_, x.type) == std::tie(target_name, root->question_.qclass, root->question_.qtype); })
                                                     | std::ranges::to<std::vector>();

                if (!target_records.empty()) {
                    for (auto const& x : target_records) cname_records.push_back(x);
                    send_response(id, flags, cname_records, root_ns_endpoint); // send response using one of the target_records and all of the cname records
                } else {
                    if (cname_records.empty()) {
                        // there might be other records to check
                        return;
                    }
                    // there are no records matching the client's request, but there are cname records that form a chain, the last of which
                    // is the domain we need. Use this domain (in target_name) to do another search for the record.
                    send_query(id, target_record, make_endpoint(target_name)); // send query to the root nameserver with target_name as the endpoint
                }
                return;
            }
            
            // AA=1
            if (flags & 0x400) {
                if (ancount == 0) {
                    // there's an issue
                    std::cerr << "Answer is empty despite AA=1. See Authority or Additional\n";
                    return;
                }
            }

            // Answer
            // |
            // v
            // Authority
            // |
            // v
            // Additional

            // look for the Additional section. That is where I.P. addresses are stored
            // The additional section can have multiple records
            // The Authority section has a domain name that corresponds to a record in Additional.
            // Use RDATA from Authority and match it with NAME in Additional

            bool found = false;

            std::vector<Resource_Record> authority_records, additional_records;

            for (int i = 0; i < nscount; i++) {
                auto r = Parser::make_resource_record(buffer, cur);
                authority_records.push_back(r);
                record_map[r.rdata] = r;
            }
            Resource_Record foundRecord;
            for (int i = 0; i < arcount; i++) {
                auto temp = Parser::make_resource_record(buffer, cur);
                additional_records.push_back(temp);
            }

            
            auto matchv = authority_records | std::views::filter([&](auto const& x)
                { return std::tie(x.name, x.type, x.class_) == std::tie(root->question_.qname, root->question_.qtype, root->question_.qclass); });

            std::unordered_map<std::string_view, Resource_Record> matcher;
            for (auto const& auth_record : matchv) {
                matcher[auth_record.rdata] = auth_record;
            }

            std::random_device rd;
            std::mt19937 g(rd());
            std::shuffle(additional_records.begin(), additional_records.end(), g);

            std::optional<Resource_Record> referral_record;
            for (auto const& add_record : additional_records) {
                if (auto it = matcher.find(add_record.name); it != matcher.end() && it->second.type == add_record.type && it->second.class_ == add_record.class_) {
                    referral_record = it->second;
                    break;
                }
            }

            if (referral_record) {
                send_query(id, *referral_record, make_endpoint(referral_record->rdata));
            }
        }
    }

    // send a query back to the root nameserver
    void send_query(uint16_t id, Resource_Record const& record, udp::endpoint const& endpoint) {
        socketstream stream{context, endpoint};
        auto client_profile = clients_.get_root_profile(id);
        std::uint16_t trans_id = tid();
        clients_.link_new_id(id, trans_id);

        stream << trans_id
               << 0x0100 // QR (0), OPCODE (0000), AA (0), TC (0), RD (1), RA (1), Z, RDCODE (0000)
               << 0x0001 // QDCOUNT
               << 0x0000 // ANSCOUNT
               << 0x0000 // NSCOUNT
               << 0x0000; // ARCOUNT

        stream << record.name
               << record.type
               << record.class_;
    }

    // send response back to the client with the original question and the answer
    void send_response(std::uint16_t id, std::span<Resource_Record> records, udp::endpoint const& endpoint) {
        socketstream stream{context, endpoint};
        auto client_profile = clients_.get_root_profile(id);
        std::uint16_t flags = client_profile->flags_;
        std::uint16_t trans_id = tid();

        flags |= 0x8080;

        stream << trans_id
               << flags // QR (1), OPCODE (0000), AA (0), TC (0), RD (1), RA (1), Z, RDCODE (0000)
               << 0x0001 // QDCOUNT
               << htons(static_cast<std::uint16_t>(records.size())) // ANSCOUNT
               << 0x0000 // NSCOUNT
               << 0x0000; // ARCOUNT
        stream << client_profile->question_;
        for (auto const& record : records)
            stream << record;
    }

    uint16_t tid() {
        std::random_device rd{};
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint16_t> distrib(0, 255);
        return distrib(gen) << 8 | distrib(gen);
    }

    udp::endpoint make_endpoint(std::string_view sv) const {
        return udp::endpoint(asio::ip::make_address(sv), DNS_PORT);
    }

    asio::io_context& context;
	asio::ip::udp::socket socket_;
    client_manager clients_;
    std::unordered_map<std::string, Resource_Record> record_map;
};

int main()
{
  using namespace std;
  try
  {
    asio::io_context io_context;
    dns_resolver dns(io_context, 8080);
    /*
    tcp::acceptor acceptor(io_context, tcp::endpoint(tcp::v4(), 8080));
    std::vector<std::uint8_t> response;
    //for (;;)
    {
      tcp::socket socket(io_context);
      acceptor.accept(socket);

      unsigned char header[12]{};
      std::error_code ignored_error;
      size_t len = socket.read_some(asio::buffer(header), ignored_error);

      uint16_t trans_id = generate_transaction_id();
      response.push_back(trans_id >> 8);
      response.push_back(trans_id);

      uint16_t question_count;
      memcpy(&question_count, header + 4, sizeof(uint16_t));

      if (question_count != 0) {
	// Has question entries
	std::vector<std::string> domain_parts;
	uint8_t next_byte;
        while (socket.read_some(asio::buffer(&next_byte, 1), ignored_error) && next_byte != 0) {
		int token_length = static_cast<int>(next_byte) - '0';
		std::string str;
		str.resize(token_length);
		socket.read_some(asio::buffer(str), ignored_error);
		domain_parts.push_back(str);
	}

	// read the rest of the packet
	uint16_t question_type, question_class;
	socket.read_some(asio::buffer(&question_type, 1), ignored_error);
	socket.read_some(asio::buffer(&question_class, 1), ignored_error);

	tcp::socket messenger(io_context);
	tcp::endpoint endpoint(asio::ip::address::from_string("192.33.4.12"), DNS_PORT);
	messenger.connect(endpoint);

	auto truncated = truncate_qname(domain_parts);
	asio::write(messenger, asio::buffer(&response, sizeof(packet)), ignored_error);
	asio::write(messenger, asio::buffer(truncated), ignored_error);
	asio::write(messenger, asio::buffer(&question_type, sizeof question_type), ignored_error);
	asio::write(messenger, asio::buffer(&question_class, sizeof question_class), ignored_error);
      }
    }*/
    io_context.run();
  }
  catch (std::exception& e) {
    std::cerr << "Exception message: " << e.what() << std::endl;
  }

  return 0;
}
