// SpeechLink - UDP socket (IPv4 and IPv6). SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <sys/socket.h>

struct PeerAddress {
    sockaddr_storage storage{};
    socklen_t length = 0;
    bool operator==(const PeerAddress& other) const;
    std::string toString() const;  // "192.0.2.1:5000" or "[2001:db8::1]:5000"
    std::string exactKey() const;    // address + port as bytes, for cookies and comparisons
    std::string networkKey() const;  // IPv4 address, or IPv6 /64 network: one record per real-world sender
};

class UdpSocket {
public:
    // Host: listens on every interface, IPv6 and IPv4 together when the system allows it.
    static std::optional<UdpSocket> openForHosting(std::uint16_t port, std::string& errorMessage);
    // Join: resolves the host name and connects, so the kernel drops packets from anyone else.
    static std::optional<UdpSocket> openForJoining(const std::string& hostName, std::uint16_t port,
                                                   PeerAddress& serverAddressOut, std::string& errorMessage);

    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;
    ~UdpSocket();

    bool sendTo(std::span<const unsigned char> packet, const PeerAddress& destination);
    // Waits up to timeoutMilliseconds. Returns the packet length, or nothing on timeout.
    // Packets larger than the buffer are dropped, never truncated.
    std::optional<std::size_t> receive(std::span<unsigned char> buffer, PeerAddress& sender, int timeoutMilliseconds);

private:
    UdpSocket(int fileDescriptorIn, bool connectedIn) : fileDescriptor(fileDescriptorIn), connected(connectedIn) {}
    int fileDescriptor = -1;
    bool connected = false;
    std::atomic<unsigned long> consecutiveSendFailures = 0;  // the network and audio threads both send
};
