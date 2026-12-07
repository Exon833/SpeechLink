// SpeechLink - password-authenticated, post-quantum hybrid handshake.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Messages over UDP:
//   ClientHello   [0x01][version][session id 16][CPace share Ya 32][X-Wing public key 1216][cookie 16] = 1282 bytes
//   CookieReply   [0x04][cookie 16]                                                                 =   17 bytes
//   ServerHello   [0x02][CPace share Yb 32][X-Wing ciphertext 1120][server confirmation 32]          = 1185 bytes
//   ClientConfirm [0x03][client confirmation 32]                                                  =   33 bytes
// The host answers a ClientHello with an expensive ServerHello only if it carries a cookie the host
// recently sent to that exact address (see CallSession), so faked source addresses cost it nothing.
// The cookie is not part of the cryptographic transcript. Every reply is smaller than the request,
// so the host cannot be used to amplify traffic.
//
// Password check: CPace (draft-irtf-cfrg-cpace-21, ristretto255 + SHA-512). Without the password an
// attacker cannot finish the exchange, and a recorded handshake gives nothing to test guesses against.
// Before CPace, the password is stretched with Argon2id (salt = session id) so that even an attacker
// who later breaks discrete logs (a quantum computer) pays 256 MiB of Argon2id work per guess.
//
// Post-quantum confidentiality: X-Wing (ML-KEM-768 + X25519). Its shared secret is mixed with the
// CPace key, so recorded calls stay secret even if elliptic-curve crypto is broken later.
//
// Key schedule: HKDF-SHA-512, salt = SHA-512 of the whole transcript, input = CPace key || X-Wing secret.
#pragma once

#include "Functions/SecureMemory.hpp"

#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <vector>

constexpr unsigned char handshakeProtocolVersion = 1;
constexpr std::size_t sessionIdBytes = 16;
constexpr std::size_t cpaceShareBytes = 32;
constexpr std::size_t xwingPublicKeyBytes = 1216;
constexpr std::size_t xwingCiphertextBytes = 1120;
constexpr std::size_t confirmationTagBytes = 32;
constexpr std::size_t cookieBytes = 16;
constexpr std::size_t clientHelloAuthenticatedBytes = 1 + 1 + sessionIdBytes + cpaceShareBytes + xwingPublicKeyBytes;
constexpr std::size_t clientHelloBytes = clientHelloAuthenticatedBytes + cookieBytes;
constexpr std::size_t cookieReplyBytes = 1 + cookieBytes;
constexpr std::size_t serverHelloBytes = 1 + cpaceShareBytes + xwingCiphertextBytes + confirmationTagBytes;
constexpr std::size_t clientConfirmBytes = 1 + confirmationTagBytes;
constexpr std::size_t minimumPasswordLength = 12;

struct EstablishedSession {
    SecureBuffer sendingKey;
    SecureBuffer receivingKey;
    std::string shortAuthenticationString;  // e.g. "K7Q-M2X"; both people should see the same code
    // Client: the ClientConfirm packet to send. Server: the ClientConfirm packet it must receive.
    std::array<unsigned char, clientConfirmBytes> clientConfirmPacket{};
};

class ClientHandshake {
public:
    // Creates fresh random secrets and the ClientHello. Throws std::runtime_error on crypto failure.
    explicit ClientHandshake(std::span<const unsigned char> password);
    std::span<const unsigned char> clientHello() const { return clientHelloPacket; }
    void setCookie(std::span<const unsigned char> cookie);  // from the host's CookieReply
    // Empty result: malformed reply, or the server does not know the same password.
    std::optional<EstablishedSession> processServerHello(std::span<const unsigned char> serverHello);

private:
    SecureBuffer cpaceScalar;
    SecureBuffer xwingSecretKey;
    std::vector<unsigned char> clientHelloPacket;
};

struct ServerHandshakeResult {
    std::vector<unsigned char> serverHello;
    EstablishedSession session;
};

// Cheap check (no Argon2id): right size, type and version, and a valid CPace share.
bool isPlausibleClientHello(std::span<const unsigned char> clientHello);

// Empty result: malformed ClientHello, unsupported version or invalid CPace share.
// A wrong password is NOT detected here; the client detects it, and the server never gets a valid confirm.
std::optional<ServerHandshakeResult> respondToClientHello(std::span<const unsigned char> clientHello,
                                                          std::span<const unsigned char> password);

// Constant-time check of a received ClientConfirm against the expected one.
bool isExpectedClientConfirm(std::span<const unsigned char> received, const EstablishedSession& session);

// CPace building blocks, exposed so the self-test can check them against the draft's test vectors.
namespace CpaceRistretto255 {
std::vector<unsigned char> lengthValueConcatenate(std::initializer_list<std::span<const unsigned char>> parts);
SecureBuffer generatorString(std::span<const unsigned char> passwordRelatedString,
                             std::span<const unsigned char> channelIdentifier, std::span<const unsigned char> sessionId);
bool calculateGenerator(std::span<const unsigned char> passwordRelatedString,
                        std::span<const unsigned char> channelIdentifier, std::span<const unsigned char> sessionId,
                        SecureBuffer& generatorOut);
// Returns false (abort) for invalid points or an identity result, as CPace requires.
bool scalarMultiplyVerified(const unsigned char* scalar, const unsigned char* point, unsigned char* resultOut);
// Initiator-responder ISK: SHA-512(lv_cat(DSI_ISK, sid, K) || lv_cat(Ya, ADa) || lv_cat(Yb, ADb)).
SecureBuffer intermediateSessionKey(std::span<const unsigned char> sessionId, std::span<const unsigned char> sharedPointK,
                                    std::span<const unsigned char> initiatorShare, std::span<const unsigned char> initiatorData,
                                    std::span<const unsigned char> responderShare, std::span<const unsigned char> responderData);
}  // namespace CpaceRistretto255
