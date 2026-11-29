#include <asio.hpp>
#include <iostream>
#include <string>
#include <ctime>
#include <iomanip>
#include <bits/stdc++.h>
using namespace std;
using asio::ip::tcp;
using asio::ip::udp;

enum class LookupState {
    AWAITING_ROOT_RESPONSE,
    AWAITING_TLD_RESPONSE,
	AWAITING_AUTH_RESPONSE
};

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

    void handle_packet(std::shared_ptr<std::vector<uint8_t>> buffer, size_t length,
                       const asio::ip::udp::endpoint& client_endpoint) {
        std::cout << "Received " << length << " bytes from " << client_endpoint << "\n";

        uint16_t trans_id = ((*buffer)[0] << 7) | (*buffer)[1]; // the first and second byte make up the trans id
        uint8_t QR =     (*buffer)[2] >> 7; // the flags start on the 3rd byte
        uint8_t OPCODE = (*buffer)[2] >> 3;
        uint8_t RD =     (*buffer)[2] & 1;
        uint8_t RA =     (*buffer)[3] >> 7;

        // is it a query
        if (QR == 0) {
            if (QD == 1) {
                // fetch from cache, don't send to root server
                // but we can't right now, so just continue
            }
            client[trans_id] = { client_endpoint };

            // find the top level domain (TLD)
            std::vector<std::uint8_t> top_level_domain;
            // start at the 12th byte, skipping the header
            int start = 12, i = start, prev;
            for (; i < buffer->size() && (*buffer)[i] != 0; i++) {
                prev = i;
                i += (*buffer)[i];
            }

            if (!(++i < buffer->size())) {
                // something went wrong
                std::cerr << "Something went wrong\n";
                return;
            }

            
            record[trans_id] = { LookupState::AWAITING_ROOT_RESPONSE, { buffer->data() + start, buffer->data() + i - 1 } };
            top_level_domain.assign(buffer->data() + prev + 1, buffer->data() + prev + 1 + (*buffer)[prev]);

            // send packet to root nameserver
    
            std::vector<std::uint8_t> response_buf = {
                tid(), tid(),
                0x0, 0x0,
                0x0, 0x0,
                0x0, 0x0,
                0x0, 0x0,
                0x0, 0x0,
                static_cast<std::uint8_t>(top_level_domain.size())
            };

            for (int i = 0; i < top_level_domain.size(); i++) response_buf.push_back(top_level_domain[i]);
            for (int x : {0x0, 0x01, 0x0, 0x01}) response_buf.push_back(x);

            udp::endpoint recv_endp(asio::ip::make_address(ROOT_NS_IP), DNS_PORT);
            send_to(recv_endp, response_buf);

        } else { // it is a response

        }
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

    struct client_profile {
        asio::ip::udp::endpoint endpoint;
    };

	struct request_state {
		LookupState status;
		std::vector<std::uint8_t> full_domain;
	};

    asio::io_context& context;
	asio::ip::udp::socket socket_;
    std::unordered_map<std::uint16_t, client_profile> client;
	std::unordered_map<std::uint16_t, request_state> record;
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
