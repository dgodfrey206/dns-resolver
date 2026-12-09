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


using Buffer = std::vector<std::uint8_t>;

inline constexpr auto HEADER_BLOCK_SIZE = 12;
inline constexpr auto DNS_PORT = 53;
inline constexpr std::string ROOT_NS_IP = "202.12.27.33";

class dns_resolver {
public:
    dns_resolver(asio::io_context& io_context, uint16_t port)
        : context(io_context), socket_(context, asio::ip::udp::endpoint(asio::ip::udp::v4(), port))
    {
        start_receive();
    }

private:
    void start_receive() {
        auto buffer = std::make_shared<std::vector<uint8_t>>(4096);
        auto remote_endpoint = std::make_shared<asio::ip::udp::endpoint>();

        socket_.async_receive_from(
            asio::buffer(*buffer), *remote_endpoint,
            [this, buffer, remote_endpoint](const asio::error_code& error, size_t bytes_transferred) {
                if (socket_.is_open()) {
                    start_receive();
                }

                if (!error && bytes_transferred > 0) {
                    handle_packet(buffer, bytes_transferred, *remote_endpoint);
                } else {
                    std::cerr << "Receive error: " << error.message() << "\n";
                }
            });
    }

    void handle_packet(std::shared_ptr<std::vector<uint8_t>> buffer, size_t length, const asio::ip::udp::endpoint& client_endpoint) {
        std::cout << "Received " << length << " bytes from " << client_endpoint << "\n";

        auto& buf = *buffer;

        uint16_t id = (static_cast<uint16_t>(buf[0]) << 8) | buf[1]; // the first and second byte make up the trans id
        uint8_t QR =     buf[2] >> 7; // the flags start on the 3rd byte
        uint8_t AA =     (buf[2] >> 2) & 1; // authoritative answer
        uint8_t OPCODE = (buf[2] >> 3) & 1;
        uint8_t RD =     buf[2] & 1;
        uint8_t RA =     buf[3] >> 7;
        
        int cur = 4;

        auto consume_double_octet = [&]() {
            uint16_t res = static_cast<std::uint16_t>(buf[cur]) << 8 | buf[cur + 1];
            cur += 2;
            return res;
        };

        uint16_t qdcount = consume_double_octet();
        uint16_t ancount = consume_double_octet();
        uint16_t nscount = consume_double_octet();
        uint16_t arcount = consume_double_octet();

        Buffer qname_;
        uint16_t qtype_, qclass_;
        for (auto i = 0; i < qdcount; i++) {
            qname_.clear();
            cur = read_name(HEADER_BLOCK_SIZE, *buffer, qname_);
            qtype_ = consume_double_octet();
            qclass_ = consume_double_octet();
        }

        if (QR == 0) {
            client_stub[id].endpoint = client_endpoint;

            client_stub[id].qname = qname_;
            client_stub[id].qtype = qtype_;
            client_stub[id].qclass = qclass_;

            if (RD == 0) {
                // fetch from cache, don't send to root server
                // but we can't right now, so just continue
            }

            std::uint8_t a = tid(), b = tid();
            id_record[(static_cast<std::uint16_t>(a) << 8) | b] = id;

            Buffer response_buf = {
                a, b,
                0x0, 0x0,
                0x0, 0x0,
                0x0, 0x0,
                0x0, 0x0,
                0x0, 0x0,
            };

            for (int i = 0; i < qname_.size(); i++) response_buf.push_back(qname_[i]);
            for (int x : {0x0, 0x01, 0x0, 0x01}) response_buf.push_back(x);

            udp::endpoint recv_endp(asio::ip::make_address(ROOT_NS_IP), DNS_PORT);
            send_to(recv_endp, response_buf);
        } else {
            // if QTYPE, QCLASS, QTYPE do not match the client, abort
            if (!std::equal(qname_.begin(), qname_.end(), client_stub[id].qname.begin()) || qtype_ != client_stub[id].qtype || qclass_ != client_stub[id].qclass) {
                std::cerr << "Cannot verify identity\n";
                return;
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

            if (AA == 1) {
                // check Answer for the IP Address
                return;
            }

            bool found = false;

            for (int i = 0; i < nscount; i++) {
                std::string name, rdata;
                cur = read_name(cur, buf, name);
                uint16_t type = consume_double_octet();
                uint16_t class_ = consume_double_octet();
                uint16_t a = consume_double_octet();
                uint16_t b = consume_double_octet();
                uint16_t rdlength = consume_double_octet();
                for (int i = 0; i < rdlength; i++) {
                    rdata += buf[cur++];
                }
                record_map[rdata] = resource_record{
                    name,
                    type,
                    class_,
                    static_cast<int>(a) << 8 | b,
                    rdlength,
                    rdata
                };
            }
            resource_record foundRecord;
            for (int i = 0; i < arcount; i++) {
                std::string name, rdata;
                cur = read_name(cur, buf, name);
                uint16_t type = consume_double_octet();
                uint16_t a = consume_double_octet();
                uint16_t b = consume_double_octet();
                uint16_t rdlength = consume_double_octet();
                for (int i = 0; i < rdlength; i++) {
                    rdata += buf[cur++];
                }

                if (record_map.find(name) != record_map.end()) {
                    found = true;
                    foundRecord = record_map[name];
                    break;
                }
            }

            if (found) {
                std::uint16_t client_id = id;
                std::uint8_t a, b;
                udp::endpoint endp;
                if (AA) {
                    while (id_record.find(id) != id_record.end()) client_id = id_record[client_id];
                    a = client_id >> 8;
                    b = static_cast<std::uint8_t>(client_id);
                    endp = client_stub[client_id].endpoint;
                } else {
                    a = tid();
                    b = tid();
                    id_record[(static_cast<std::uint16_t>(a) << 8) | b] = id;
                    endp = udp::endpoint(asio::ip::make_address(foundRecord.rdata), DNS_PORT);
                }
                
                Buffer response_buf = {
                    a, b,
                    0x81, 0x80, // QR (1), OPCODE (0000), AA (0), TC (0), RD (1), RA (1), Z, RDCODE (0000)
                    0x0, 0x1, // QDCOUNT
                    0x0, 0x1, // ANSCOUNT
                    0x0, 0x0, // NSCOUNT
                    0x0, 0x0, // ARCOUNT
                };

                for (int i = 0; i < client_stub[id].qname.size(); i++) {
                    response_buf.push_back(client_stub[id].qname[i]);
                }
                response_buf.push_back(client_stub[id].qtype >> 8);
                response_buf.push_back(static_cast<std::uint8_t>(client_stub[id].qtype));
                response_buf.push_back(client_stub[id].qclass >> 8);
                response_buf.push_back(static_cast<std::uint8_t>(client_stub[id].qclass));

                for (int i = 0; i < foundRecord.name.size(); i++) {
                    response_buf.push_back(foundRecord.name[i]);
                }
                response_buf.push_back(foundRecord.type);
                response_buf.push_back(foundRecord.class_);
                response_buf.push_back(foundRecord.ttl);
                response_buf.push_back(foundRecord.rdlength);
                for (int i = 0; i < foundRecord.rdlength; i++) {
                    response_buf.push_back(foundRecord.rdata[i]);
                }

                send_to(endp, response_buf);
            }
        }
    }

    template<class T>
    int read_name(int cur, Buffer const& buf, T& name) {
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

    void send_to(const asio::ip::udp::endpoint& endpoint, Buffer const& buffer) {
        asio::ip::udp::socket sender(context);
        sender.open(udp::v4());
        sender.send_to(asio::buffer(buffer), endpoint);
    }

    uint8_t tid() {
        std::random_device rd{};
        std::mt19937 gen(rd());
        std::uniform_int_distribution<uint8_t> distrib(0, 255);
        return distrib(gen);
    }

	struct profile {
        asio::ip::udp::endpoint endpoint;
        Buffer qname;
        uint16_t qtype, qclass;
	};

    struct resource_record {
        std::string name;
        std::uint16_t type, class_;
        int ttl;
        std::uint16_t rdlength;
        std::string rdata;
    };

    asio::io_context& context;
	asio::ip::udp::socket socket_;
    std::unordered_map<std::uint16_t, profile> client_stub;
    std::unordered_map<std::uint16_t, std::uint16_t> id_record;
    std::unordered_map<std::string, resource_record> record_map;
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
