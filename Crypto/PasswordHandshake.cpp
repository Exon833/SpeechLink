// SpeechLink - password-authenticated, post-quantum hybrid handshake.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "Crypto/PasswordHandshake.hpp"

#include "Crypto/SecureChannel.hpp"

#include <algorithm>
#include <cstring>
#include <sodium.h>
#include <stdexcept>
#include <string_view>

namespace {

constexpr std::string_view cpaceDomainSeparator = "CPaceRistretto255";
constexpr std::string_view cpaceIskDomainSeparator = "CPaceRistretto255_ISK";
constexpr std::string_view speechLinkChannelIdentifier = "SpeechLink-v1";
constexpr std::size_t sha512InputBlockBytes = 128;
constexpr std::size_t stretchedPasswordBytes = 32;

std::span<const unsigned char> asBytes(std::string_view text) {
    return {reinterpret_cast<const unsigned char*>(text.data()), text.size()};
}

// LEB128 length prefix followed by the data (CPace prepend_len).
void appendLengthPrefixed(std::vector<unsigned char>& output, std::span<const unsigned char> data) {
    std::size_t remainingLength = data.size();
    do {
        unsigned char lengthByte = static_cast<unsigned char>(remainingLength & 0x7F);
        remainingLength >>= 7;
        if (remainingLength != 0) lengthByte |= 0x80;
        output.push_back(lengthByte);
    } while (remainingLength != 0);
    output.insert(output.end(), data.begin(), data.end());
}

std::size_t lengthPrefixSize(std::size_t length) {
    std::size_t byteCount = 1;
    while (length >= 128) { length >>= 7; ++byteCount; }
    return byteCount;
}

// Argon2id(password, salt = session id). 256 MiB, so a future attacker pays dearly per guess.
SecureBuffer stretchPassword(std::span<const unsigned char> password, std::span<const unsigned char> sessionId) {
    static_assert(sessionIdBytes == crypto_pwhash_SALTBYTES);
    SecureBuffer stretched(stretchedPasswordBytes);
    if (crypto_pwhash(stretched.data(), stretched.size(), reinterpret_cast<const char*>(password.data()),
            password.size(), sessionId.data(), crypto_pwhash_OPSLIMIT_MODERATE,
            crypto_pwhash_MEMLIMIT_MODERATE, crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("Argon2id ran out of memory");
    }
    return stretched;
}

struct DerivedKeys {
    SecureBuffer clientToServerKey{channelKeyBytes};
    SecureBuffer serverToClientKey{channelKeyBytes};
    SecureBuffer serverConfirmationKey{crypto_auth_hmacsha512256_KEYBYTES};
    SecureBuffer clientConfirmationKey{crypto_auth_hmacsha512256_KEYBYTES};
    std::array<unsigned char, crypto_hash_sha512_BYTES> transcriptHash{};
    std::string shortAuthenticationString;
};

std::string formatShortAuthenticationString(const unsigned char* fiveBytes) {
    static constexpr char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";  // no I, O, 0, 1
    std::uint64_t bits = 0;
    for (int byteIndex = 0; byteIndex < 5; ++byteIndex) bits = (bits << 8) | fiveBytes[byteIndex];
    std::string code;
    for (int characterIndex = 0; characterIndex < 6; ++characterIndex) {  // 6 x 5 bits = 30 bits
        code.push_back(alphabet[(bits >> (35 - 5 * characterIndex)) & 31]);
        if (characterIndex == 2) code.push_back('-');
    }
    return code;
}

// transcriptBytes = ClientHello || ServerHello without its confirmation tag.
DerivedKeys deriveSessionKeys(const SecureBuffer& intermediateSessionKey, const unsigned char* xwingSharedSecret,
                              std::span<const unsigned char> clientHello, std::span<const unsigned char> serverHelloBody) {
    DerivedKeys keys;
    crypto_hash_sha512_state transcriptState;
    crypto_hash_sha512_init(&transcriptState);
    const auto label = asBytes("SpeechLink v1 handshake transcript");
    crypto_hash_sha512_update(&transcriptState, label.data(), label.size());
    crypto_hash_sha512_update(&transcriptState, clientHello.data(), clientHello.size());
    crypto_hash_sha512_update(&transcriptState, serverHelloBody.data(), serverHelloBody.size());
    crypto_hash_sha512_final(&transcriptState, keys.transcriptHash.data());

    SecureBuffer inputKeyMaterial(intermediateSessionKey.size() + crypto_kem_SHAREDSECRETBYTES);
    std::memcpy(inputKeyMaterial.data(), intermediateSessionKey.data(), intermediateSessionKey.size());
    std::memcpy(inputKeyMaterial.data() + intermediateSessionKey.size(), xwingSharedSecret, crypto_kem_SHAREDSECRETBYTES);
    SecureBuffer pseudorandomKey(crypto_kdf_hkdf_sha512_KEYBYTES);
    crypto_kdf_hkdf_sha512_extract(pseudorandomKey.data(), keys.transcriptHash.data(), keys.transcriptHash.size(),
                                   inputKeyMaterial.data(), inputKeyMaterial.size());

    auto expand = [&](SecureBuffer& output, std::string_view info) {
        crypto_kdf_hkdf_sha512_expand(output.data(), output.size(), info.data(), info.size(), pseudorandomKey.data());
    };
    expand(keys.clientToServerKey, "SpeechLink v1 client-to-server key");
    expand(keys.serverToClientKey, "SpeechLink v1 server-to-client key");
    expand(keys.serverConfirmationKey, "SpeechLink v1 server confirmation");
    expand(keys.clientConfirmationKey, "SpeechLink v1 client confirmation");
    SecureBuffer codeBytes(5);
    expand(codeBytes, "SpeechLink v1 short authentication string");
    keys.shortAuthenticationString = formatShortAuthenticationString(codeBytes.data());
    return keys;
}

std::array<unsigned char, confirmationTagBytes> confirmationTag(const SecureBuffer& key,
                                                                const std::array<unsigned char, 64>& transcriptHash) {
    std::array<unsigned char, confirmationTagBytes> tag{};
    crypto_auth_hmacsha512256(tag.data(), transcriptHash.data(), transcriptHash.size(), key.data());
    return tag;
}

// Runs CPace for one side. Returns the ISK, or an empty buffer if the peer's share is invalid.
SecureBuffer runCpace(std::span<const unsigned char> sessionId,
                      const unsigned char* ownScalar, const unsigned char* peerShare,
                      std::span<const unsigned char> clientShare, std::span<const unsigned char> clientData,
                      std::span<const unsigned char> serverShare, std::span<const unsigned char> serverData) {
    std::array<unsigned char, crypto_scalarmult_ristretto255_BYTES> sharedPoint{};
    if (!CpaceRistretto255::scalarMultiplyVerified(ownScalar, peerShare, sharedPoint.data())) return {};
    SecureBuffer isk = CpaceRistretto255::intermediateSessionKey(sessionId, sharedPoint, clientShare, clientData,
                                                                 serverShare, serverData);
    sodium_memzero(sharedPoint.data(), sharedPoint.size());
    return isk;
}

}  // namespace

// ---------------- CPace (draft-irtf-cfrg-cpace-21, CPACE-RISTR255-SHA512) ----------------

std::vector<unsigned char> CpaceRistretto255::lengthValueConcatenate(
    std::initializer_list<std::span<const unsigned char>> parts) {
    std::vector<unsigned char> output;
    for (const auto& part : parts) appendLengthPrefixed(output, part);
    return output;
}

SecureBuffer CpaceRistretto255::generatorString(std::span<const unsigned char> passwordRelatedString,
                                                std::span<const unsigned char> channelIdentifier,
                                                std::span<const unsigned char> sessionId) {
    const std::size_t usedBytes = lengthPrefixSize(passwordRelatedString.size()) + passwordRelatedString.size() +
                                  lengthPrefixSize(cpaceDomainSeparator.size()) + cpaceDomainSeparator.size() + 1;
    const std::size_t zeroPaddingLength = usedBytes < sha512InputBlockBytes ? sha512InputBlockBytes - usedBytes : 0;
    const std::vector<unsigned char> zeroPadding(zeroPaddingLength, 0);
    std::vector<unsigned char> joined = lengthValueConcatenate(
        {asBytes(cpaceDomainSeparator), passwordRelatedString, zeroPadding, channelIdentifier, sessionId});
    SecureBuffer result(joined.size());  // contains the password, so keep it in locked memory
    std::copy(joined.begin(), joined.end(), result.data());
    sodium_memzero(joined.data(), joined.size());
    return result;
}

bool CpaceRistretto255::calculateGenerator(std::span<const unsigned char> passwordRelatedString,
                                           std::span<const unsigned char> channelIdentifier,
                                           std::span<const unsigned char> sessionId, SecureBuffer& generatorOut) {
    const SecureBuffer generatorInput = generatorString(passwordRelatedString, channelIdentifier, sessionId);
    SecureBuffer generatorHash(crypto_core_ristretto255_HASHBYTES);
    crypto_hash_sha512(generatorHash.data(), generatorInput.data(), generatorInput.size());
    generatorOut = SecureBuffer(crypto_core_ristretto255_BYTES);
    return crypto_core_ristretto255_from_hash(generatorOut.data(), generatorHash.data()) == 0;
}

bool CpaceRistretto255::scalarMultiplyVerified(const unsigned char* scalar, const unsigned char* point,
                                               unsigned char* resultOut) {
    // libsodium rejects non-canonical encodings and returns -1 when the result is the identity.
    return crypto_scalarmult_ristretto255(resultOut, scalar, point) == 0;
}

SecureBuffer CpaceRistretto255::intermediateSessionKey(
    std::span<const unsigned char> sessionId, std::span<const unsigned char> sharedPointK,
    std::span<const unsigned char> initiatorShare, std::span<const unsigned char> initiatorData,
    std::span<const unsigned char> responderShare, std::span<const unsigned char> responderData) {
    std::vector<unsigned char> hashInput =
        lengthValueConcatenate({asBytes(cpaceIskDomainSeparator), sessionId, sharedPointK});
    const auto initiatorPart = lengthValueConcatenate({initiatorShare, initiatorData});
    const auto responderPart = lengthValueConcatenate({responderShare, responderData});
    hashInput.insert(hashInput.end(), initiatorPart.begin(), initiatorPart.end());
    hashInput.insert(hashInput.end(), responderPart.begin(), responderPart.end());
    SecureBuffer isk(crypto_hash_sha512_BYTES);
    crypto_hash_sha512(isk.data(), hashInput.data(), hashInput.size());
    sodium_memzero(hashInput.data(), hashInput.size());  // contains K
    return isk;
}

// ---------------- Client side ----------------

ClientHandshake::ClientHandshake(std::span<const unsigned char> password)
    : cpaceScalar(crypto_core_ristretto255_SCALARBYTES), xwingSecretKey(crypto_kem_SECRETKEYBYTES) {
    clientHelloPacket.resize(clientHelloBytes);
    unsigned char* writePosition = clientHelloPacket.data();
    *writePosition++ = PacketType::ClientHello;
    *writePosition++ = handshakeProtocolVersion;
    unsigned char* sessionId = writePosition;
    randombytes_buf(sessionId, sessionIdBytes);
    writePosition += sessionIdBytes;
    unsigned char* clientShare = writePosition;
    writePosition += cpaceShareBytes;
    unsigned char* xwingPublicKey = writePosition;

    const SecureBuffer stretchedPassword = stretchPassword(password, {sessionId, sessionIdBytes});
    SecureBuffer generator;
    if (!CpaceRistretto255::calculateGenerator({stretchedPassword.data(), stretchedPassword.size()},
            asBytes(speechLinkChannelIdentifier), {sessionId, sessionIdBytes}, generator)) {
        throw std::runtime_error("CPace generator derivation failed");
    }
    crypto_core_ristretto255_scalar_random(cpaceScalar.data());
    if (crypto_scalarmult_ristretto255(clientShare, cpaceScalar.data(), generator.data()) != 0 ||
        crypto_kem_keypair(xwingPublicKey, xwingSecretKey.data()) != 0) {
        throw std::runtime_error("Client key generation failed");
    }
}

void ClientHandshake::setCookie(std::span<const unsigned char> cookie) {
    if (cookie.size() == cookieBytes) std::copy(cookie.begin(), cookie.end(), clientHelloPacket.end() - cookieBytes);
}

std::optional<EstablishedSession> ClientHandshake::processServerHello(std::span<const unsigned char> serverHello) {
    if (serverHello.size() != serverHelloBytes || serverHello[0] != PacketType::ServerHello) return std::nullopt;
    const std::span<const unsigned char> clientHello = clientHelloPacket;
    const auto sessionId = clientHello.subspan(2, sessionIdBytes);
    const auto clientShare = clientHello.subspan(2 + sessionIdBytes, cpaceShareBytes);
    const auto xwingPublicKey = clientHello.subspan(2 + sessionIdBytes + cpaceShareBytes, xwingPublicKeyBytes);
    const auto serverShare = serverHello.subspan(1, cpaceShareBytes);
    const auto xwingCiphertext = serverHello.subspan(1 + cpaceShareBytes, xwingCiphertextBytes);
    const auto serverHelloBody = serverHello.first(serverHelloBytes - confirmationTagBytes);
    const auto receivedServerTag = serverHello.last(confirmationTagBytes);

    const SecureBuffer isk = runCpace(sessionId, cpaceScalar.data(), serverShare.data(), clientShare,
                                      xwingPublicKey, serverShare, xwingCiphertext);
    if (isk.empty()) return std::nullopt;
    SecureBuffer xwingSharedSecret(crypto_kem_SHAREDSECRETBYTES);
    if (crypto_kem_dec(xwingSharedSecret.data(), xwingCiphertext.data(), xwingSecretKey.data()) != 0) return std::nullopt;

    DerivedKeys keys = deriveSessionKeys(isk, xwingSharedSecret.data(), clientHello.first(clientHelloAuthenticatedBytes),
                                         serverHelloBody);
    const auto expectedServerTag = confirmationTag(keys.serverConfirmationKey, keys.transcriptHash);
    if (sodium_memcmp(expectedServerTag.data(), receivedServerTag.data(), confirmationTagBytes) != 0) {
        return std::nullopt;  // the server does not know the same password (or someone tampered)
    }
    EstablishedSession session;
    session.clientConfirmPacket[0] = PacketType::ClientConfirm;
    const auto clientTag = confirmationTag(keys.clientConfirmationKey, keys.transcriptHash);
    std::copy(clientTag.begin(), clientTag.end(), session.clientConfirmPacket.begin() + 1);
    session.sendingKey = std::move(keys.clientToServerKey);
    session.receivingKey = std::move(keys.serverToClientKey);
    session.shortAuthenticationString = std::move(keys.shortAuthenticationString);
    cpaceScalar.wipe();  // single use
    xwingSecretKey.wipe();
    return session;
}

// ---------------- Server side ----------------

bool isPlausibleClientHello(std::span<const unsigned char> clientHello) {
    return clientHello.size() == clientHelloBytes && clientHello[0] == PacketType::ClientHello &&
           clientHello[1] == handshakeProtocolVersion &&
           crypto_core_ristretto255_is_valid_point(clientHello.data() + 2 + sessionIdBytes) == 1;
}

std::optional<ServerHandshakeResult> respondToClientHello(std::span<const unsigned char> clientHello,
                                                          std::span<const unsigned char> password) {
    if (!isPlausibleClientHello(clientHello)) return std::nullopt;  // before the expensive Argon2id
    const auto sessionId = clientHello.subspan(2, sessionIdBytes);
    const auto clientShare = clientHello.subspan(2 + sessionIdBytes, cpaceShareBytes);
    const auto xwingPublicKey = clientHello.subspan(2 + sessionIdBytes + cpaceShareBytes, xwingPublicKeyBytes);

    ServerHandshakeResult result;
    result.serverHello.resize(serverHelloBytes);
    unsigned char* serverShare = result.serverHello.data() + 1;
    unsigned char* xwingCiphertext = serverShare + cpaceShareBytes;
    result.serverHello[0] = PacketType::ServerHello;

    const SecureBuffer stretchedPassword = stretchPassword(password, sessionId);
    SecureBuffer generator;
    if (!CpaceRistretto255::calculateGenerator({stretchedPassword.data(), stretchedPassword.size()},
            asBytes(speechLinkChannelIdentifier), sessionId, generator)) {
        return std::nullopt;
    }
    SecureBuffer serverScalar(crypto_core_ristretto255_SCALARBYTES);
    crypto_core_ristretto255_scalar_random(serverScalar.data());
    if (crypto_scalarmult_ristretto255(serverShare, serverScalar.data(), generator.data()) != 0) return std::nullopt;

    SecureBuffer xwingSharedSecret(crypto_kem_SHAREDSECRETBYTES);
    if (crypto_kem_enc(xwingCiphertext, xwingSharedSecret.data(), xwingPublicKey.data()) != 0) return std::nullopt;

    const std::span<const unsigned char> serverShareSpan{serverShare, cpaceShareBytes};
    const std::span<const unsigned char> xwingCiphertextSpan{xwingCiphertext, xwingCiphertextBytes};
    const SecureBuffer isk = runCpace(sessionId, serverScalar.data(), clientShare.data(), clientShare,
                                      xwingPublicKey, serverShareSpan, xwingCiphertextSpan);
    if (isk.empty()) return std::nullopt;

    const auto serverHelloBody = std::span<const unsigned char>(result.serverHello).first(serverHelloBytes - confirmationTagBytes);
    DerivedKeys keys = deriveSessionKeys(isk, xwingSharedSecret.data(), clientHello.first(clientHelloAuthenticatedBytes),
                                         serverHelloBody);
    const auto serverTag = confirmationTag(keys.serverConfirmationKey, keys.transcriptHash);
    std::copy(serverTag.begin(), serverTag.end(), result.serverHello.end() - confirmationTagBytes);

    result.session.clientConfirmPacket[0] = PacketType::ClientConfirm;
    const auto clientTag = confirmationTag(keys.clientConfirmationKey, keys.transcriptHash);
    std::copy(clientTag.begin(), clientTag.end(), result.session.clientConfirmPacket.begin() + 1);
    result.session.sendingKey = std::move(keys.serverToClientKey);
    result.session.receivingKey = std::move(keys.clientToServerKey);
    result.session.shortAuthenticationString = std::move(keys.shortAuthenticationString);
    return result;
}

bool isExpectedClientConfirm(std::span<const unsigned char> received, const EstablishedSession& session) {
    return received.size() == clientConfirmBytes &&
           sodium_memcmp(received.data(), session.clientConfirmPacket.data(), clientConfirmBytes) == 0;
}
