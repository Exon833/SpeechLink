// SpeechLink - UDP socket (IPv4 and IPv6). SPDX-License-Identifier: GPL-3.0-or-later
#include "Network/UdpSocket.hpp"

#include "Functions/DebugLog.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>
#include <string_view>
#include <utility>

namespace {

constexpr int receiveBufferBytes = 1 << 20;  // absorbs bursts while a handshake is being computed

void setReceiveBuffer(int fileDescriptor) {
    if (setsockopt(fileDescriptor, SOL_SOCKET, SO_RCVBUF, &receiveBufferBytes, sizeof receiveBufferBytes) != 0) {
        logWarning("Could not enlarge the UDP receive buffer: {}", std::strerror(errno));
    }
}

}  // namespace

// Copies are used instead of pointer casts: sockaddr_storage may not be read through another type.
bool PeerAddress::operator==(const PeerAddress& other) const {
    if (storage.ss_family != other.storage.ss_family) return false;
    if (storage.ss_family == AF_INET) {
        sockaddr_in left{}, right{};
        std::memcpy(&left, &storage, sizeof left);
        std::memcpy(&right, &other.storage, sizeof right);
        return left.sin_port == right.sin_port && left.sin_addr.s_addr == right.sin_addr.s_addr;
    }
    if (storage.ss_family == AF_INET6) {
        sockaddr_in6 left{}, right{};
        std::memcpy(&left, &storage, sizeof left);
        std::memcpy(&right, &other.storage, sizeof right);
        return left.sin6_port == right.sin6_port && left.sin6_scope_id == right.sin6_scope_id &&
               std::memcmp(&left.sin6_addr, &right.sin6_addr, sizeof left.sin6_addr) == 0;
    }
    return false;
}

std::string PeerAddress::exactKey() const {
    if (storage.ss_family == AF_INET) {
        sockaddr_in address{};
        std::memcpy(&address, &storage, sizeof address);
        return std::string("4") + std::string(reinterpret_cast<const char*>(&address.sin_addr), sizeof address.sin_addr) +
               std::string(reinterpret_cast<const char*>(&address.sin_port), sizeof address.sin_port);
    }
    if (storage.ss_family == AF_INET6) {
        sockaddr_in6 address{};
        std::memcpy(&address, &storage, sizeof address);
        return std::string("6") + std::string(reinterpret_cast<const char*>(&address.sin6_addr), sizeof address.sin6_addr) +
               std::string(reinterpret_cast<const char*>(&address.sin6_port), sizeof address.sin6_port) +
               std::string(reinterpret_cast<const char*>(&address.sin6_scope_id), sizeof address.sin6_scope_id);
    }
    return {};
}

std::string PeerAddress::networkKey() const {
    if (storage.ss_family == AF_INET) {
        sockaddr_in address{};
        std::memcpy(&address, &storage, sizeof address);
        return std::string("4") + std::string(reinterpret_cast<const char*>(&address.sin_addr), sizeof address.sin_addr);
    }
    if (storage.ss_family == AF_INET6) {
        sockaddr_in6 address{};
        std::memcpy(&address, &storage, sizeof address);
        const auto* bytes = reinterpret_cast<const char*>(&address.sin6_addr);
        if (IN6_IS_ADDR_V4MAPPED(&address.sin6_addr)) return std::string("4") + std::string(bytes + 12, 4);
        return std::string("6") + std::string(bytes, 8);  // one person usually controls a whole /64
    }
    return {};
}

std::string PeerAddress::toString() const {
    char hostText[INET6_ADDRSTRLEN] = "?";
    if (storage.ss_family == AF_INET) {
        sockaddr_in address{};
        std::memcpy(&address, &storage, sizeof address);
        inet_ntop(AF_INET, &address.sin_addr, hostText, sizeof hostText);
        return std::format("{}:{}", std::string_view(hostText), ntohs(address.sin_port));  // not the whole array (libc++)
    }
    if (storage.ss_family == AF_INET6) {
        sockaddr_in6 address{};
        std::memcpy(&address, &storage, sizeof address);
        inet_ntop(AF_INET6, &address.sin6_addr, hostText, sizeof hostText);
        return std::format("[{}]:{}", std::string_view(hostText), ntohs(address.sin6_port));
    }
    return "unknown address";
}

std::optional<UdpSocket> UdpSocket::openForHosting(std::uint16_t port, std::string& errorMessage) {
    int fileDescriptor = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fileDescriptor >= 0) {
        const int no = 0;
        if (setsockopt(fileDescriptor, IPPROTO_IPV6, IPV6_V6ONLY, &no, sizeof no) != 0) {  // also accept IPv4
            logWarning("Could not enable IPv4 on the IPv6 socket: {}", std::strerror(errno));
        }
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_addr = in6addr_any;
        address.sin6_port = htons(port);
        if (bind(fileDescriptor, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0) {
            setReceiveBuffer(fileDescriptor);
            logInfo("Hosting on UDP port {} (IPv6 + IPv4)", port);
            return UdpSocket(fileDescriptor, false);
        }
        close(fileDescriptor);
    }
    fileDescriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);  // IPv6 disabled on this machine
    if (fileDescriptor < 0) {
        errorMessage = std::format("Cannot create socket: {}", std::strerror(errno));
        return std::nullopt;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(port);
    if (bind(fileDescriptor, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0) {
        errorMessage = std::format("Cannot listen on port {}: {}", port, std::strerror(errno));
        close(fileDescriptor);
        return std::nullopt;
    }
    setReceiveBuffer(fileDescriptor);
    logInfo("Hosting on UDP port {} (IPv4 only)", port);
    return UdpSocket(fileDescriptor, false);
}

std::optional<UdpSocket> UdpSocket::openForJoining(const std::string& hostName, std::uint16_t port,
                                                   PeerAddress& serverAddressOut, std::string& errorMessage) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* results = nullptr;
    const std::string portText = std::to_string(port);
    if (const int status = getaddrinfo(hostName.c_str(), portText.c_str(), &hints, &results); status != 0) {
        errorMessage = std::format("Cannot find host '{}': {}", hostName, gai_strerror(status));
        return std::nullopt;
    }
    for (addrinfo* candidate = results; candidate != nullptr; candidate = candidate->ai_next) {
        const int fileDescriptor = socket(candidate->ai_family, candidate->ai_socktype | SOCK_CLOEXEC, candidate->ai_protocol);
        if (fileDescriptor < 0) continue;
        if (connect(fileDescriptor, candidate->ai_addr, candidate->ai_addrlen) == 0) {
            std::memcpy(&serverAddressOut.storage, candidate->ai_addr, candidate->ai_addrlen);
            serverAddressOut.length = candidate->ai_addrlen;
            freeaddrinfo(results);
            setReceiveBuffer(fileDescriptor);
            logInfo("Joining {}", serverAddressOut.toString());
            return UdpSocket(fileDescriptor, true);
        }
        close(fileDescriptor);
    }
    freeaddrinfo(results);
    errorMessage = std::format("Cannot reach host '{}'", hostName);
    return std::nullopt;
}

UdpSocket::UdpSocket(UdpSocket&& other) noexcept
    : fileDescriptor(std::exchange(other.fileDescriptor, -1)), connected(other.connected),
      consecutiveSendFailures(other.consecutiveSendFailures.load()) {}

UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept {
    if (this != &other) {
        if (fileDescriptor >= 0) close(fileDescriptor);
        fileDescriptor = std::exchange(other.fileDescriptor, -1);
        connected = other.connected;
        consecutiveSendFailures = other.consecutiveSendFailures.load();
    }
    return *this;
}

UdpSocket::~UdpSocket() {
    if (fileDescriptor >= 0) close(fileDescriptor);
}

bool UdpSocket::sendTo(std::span<const unsigned char> packet, const PeerAddress& destination) {
    const ssize_t sentBytes = connected
        ? send(fileDescriptor, packet.data(), packet.size(), MSG_NOSIGNAL)
        : sendto(fileDescriptor, packet.data(), packet.size(), MSG_NOSIGNAL,
                 reinterpret_cast<const sockaddr*>(&destination.storage), destination.length);
    if (sentBytes != static_cast<ssize_t>(packet.size())) {
        // Logged on the first failure of a streak and then every 500th, so a dead network cannot flood the log.
        if (const unsigned long failures = ++consecutiveSendFailures; failures % 500 == 1) {
            logWarning("Sending to {} failed: {} ({} failures in a row)", destination.toString(), std::strerror(errno), failures);
        }
        return false;
    }
    if (const unsigned long failures = consecutiveSendFailures.exchange(0); failures > 0) {
        logInfo("Sending works again after {} failures", failures);
    }
    return true;
}

std::optional<std::size_t> UdpSocket::receive(std::span<unsigned char> buffer, PeerAddress& sender,
                                              int timeoutMilliseconds) {
    pollfd waitEntry{fileDescriptor, POLLIN, 0};
    if (poll(&waitEntry, 1, timeoutMilliseconds) <= 0) return std::nullopt;
    sender.length = sizeof sender.storage;
    // MSG_TRUNC makes recvfrom report the real size, so oversized packets can be detected and dropped.
    const ssize_t receivedBytes = recvfrom(fileDescriptor, buffer.data(), buffer.size(), MSG_TRUNC,
                                           reinterpret_cast<sockaddr*>(&sender.storage), &sender.length);
    if (receivedBytes < 0) {
        // ECONNREFUSED on a connected socket means the host is not listening (ICMP port unreachable).
        if (errno == ECONNREFUSED) logDebug("Host refused the packet (nothing listening on that port)");
        return std::nullopt;
    }
    if (static_cast<std::size_t>(receivedBytes) > buffer.size()) return std::nullopt;
    return static_cast<std::size_t>(receivedBytes);
}
