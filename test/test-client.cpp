#include <asio.hpp>
#include <cstdlib>
#include <iostream>
#include <cstdint>
#include <bits/stdc++.h>
using namespace std;

using asio::ip::tcp;
using asio::ip::udp;


void wait_for_response(udp::socket& socket);

void send_packet(udp::socket& socket, udp::endpoint& endpoint) {
	std::vector<std::uint8_t> buf = {
		0x14, 0x1f, // Transaction ID (5151)
		0x01, 0x00, // Flags (Set: Recursion Desired)
		0x00, 0x01, // Questions count
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
		0x6, 'o', 'p', 'e', 'n', 'a', 'i', 0x3, 'c', 'o', 'm', 0x0,
		0x0, 0x01, // Question Type (A Record)
		0x0, 0x01 // Question Class
	};
	asio::const_buffer buffer = asio::buffer(buf);
	socket.async_send_to(buffer, endpoint, [&](const asio::error_code& err, std::size_t sz) {
		if (!err && sz > 0) {
			std::cout << "Successfully sent " << sz << " bytes\n";
			wait_for_response(socket);
		} else {
			std::cerr << "Failed to send packet\n";
		}
	});
}

int main() {
  try {
	asio::io_context io_context;

	udp::endpoint endpoint(asio::ip::address::from_string("127.0.0.1"), 5053);
	udp::socket socket(io_context);
	socket.open(asio::ip::udp::v4());

	send_packet(socket, endpoint);
	io_context.run();
  } catch (std::exception& e) {
	std::cerr << "Exception: " << e.what();
  }
}

void handle_packet(std::span<std::uint8_t> buffer) {
	int cur = 0;
	cout << "ID: " << hex << (static_cast<uint16_t>(buffer[cur] << 8) | buffer[cur+1]) << endl;
	cur += 2;
	cout << "Flags: " << bitset<16>(static_cast<uint16_t>(buffer[cur] << 8) | buffer[cur+1]) << endl;
	cur += 2;
	cout << "QDCOUNT: " << (static_cast<uint16_t>(buffer[cur] << 8) | buffer[cur+1]) << endl;
	cur += 2;
	cout << "ANCOUNT: " << (static_cast<uint16_t>(buffer[cur] << 8) | buffer[cur+1]) << endl;
	cur += 2;
	cout << "NSCOUNT: " << (static_cast<uint16_t>(buffer[cur] << 8) | buffer[cur+1]) << endl;
	cur += 2;
	cout << "ARCOUNT: " << (static_cast<uint16_t>(buffer[cur] << 8) | buffer[cur+1]) << endl;
	cur += 2;
	
	cout << "QNAME: ";
	while (buffer[cur] != 0) {
		int val = static_cast<int>(buffer[cur]);
		cout << val;
		copy(buffer.begin() + cur + 1, buffer.begin() + cur + 1 + val, ostream_iterator<char>(cout));
		cur += val + 1;
	}
	cout << 0 << '\n';
	cur++;
	cout << "QTYPE: " << (static_cast<uint16_t>(buffer[cur]) << 8 | buffer[cur+1]) << endl;
	cur += 2;
	cout << "QCLASS: " << (static_cast<uint16_t>(buffer[cur]) << 8 | buffer[cur+1]) << endl;
	cur += 2;

	cout << "ANSWER\n";
	cout << "----------\n";
	cout << "NAME: ";
	while (buffer[cur] != 0) {
		int val = static_cast<int>(buffer[cur]);
		cout << val;
		copy(buffer.begin() + cur + 1, buffer.begin() + cur + 1 + val, ostream_iterator<char>(cout));
		cur += val + 1;
	}
	cout << 0 << '\n';
	cur++;
	cout << "TYPE: " << (static_cast<uint16_t>(buffer[cur]) << 8 | buffer[cur+1]) << endl;
	cur += 2;
	cout << "CLASS: " << (static_cast<uint16_t>(buffer[cur]) << 8 | buffer[cur+1]) << endl;
	cur += 2;
	unsigned int ttl = ((static_cast<uint16_t>(buffer[cur]) << 8 | (buffer[cur+1])));
	cur += 2;
	ttl = (ttl << 16) | (static_cast<uint16_t>(buffer[cur]) << 8 | buffer[cur+1]);
	cur += 2;
	cout << "TTL: " << dec << ttl << endl;
	uint16_t length = (static_cast<uint16_t>(buffer[cur]) << 8 | buffer[cur+1]);
	cout << "RDLENGTH: " << length << endl;
	cur += 2;
	cout << "RDATA: ";
	const char* sep = "";
	string str;
	for (int i = 0; i < length; i++) {
		str += sep + std::to_string(static_cast<std::uint8_t>(buffer[cur++]));
		sep = ".";
	}
	cout << str << endl;
}

void wait_for_response(udp::socket& socket) {
	auto buffer = std::make_shared<std::vector<std::uint8_t>>(4082);
	auto endpoint = std::make_shared<udp::endpoint>();

	socket.async_receive_from(asio::buffer(*buffer), *endpoint, [buffer, endpoint, &socket](const asio::error_code& error, std::size_t bytes_read) {
		if (socket.is_open()) {
			wait_for_response(socket);
		}

		if (!error && bytes_read > 0) {
			std::cout << "Got " << bytes_read << " bytes back!\n";
			handle_packet(*buffer);
		} else {
			std::cerr << error.message() << '\n';
		}
	});
}