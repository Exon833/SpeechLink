// SpeechLink - self-test. SPDX-License-Identifier: GPL-3.0-or-later
// Run: ./speechlink_selftest   (exit code 0 = every check passed)
#include "Audio/VoiceCodec.hpp"
#include "Crypto/PasswordHandshake.hpp"
#include "Crypto/SecureChannel.hpp"
#include "Functions/CallWorker.hpp"
#include "Functions/DebugLog.hpp"
#include "Network/CallSession.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <thread>
#include <cstdio>
#include <sodium.h>
#include <string>
#include <string_view>
#include <vector>

namespace {

int failedCheckCount = 0;

void check(bool condition, std::string_view description) {
    std::printf("[%s] %.*s\n", condition ? "PASS" : "FAIL", static_cast<int>(description.size()), description.data());
    if (!condition) ++failedCheckCount;
}

std::vector<unsigned char> fromHex(std::string_view hex) {
    std::vector<unsigned char> bytes(hex.size() / 2);
    std::size_t decodedLength = 0;
    sodium_hex2bin(bytes.data(), bytes.size(), hex.data(), hex.size(), nullptr, &decodedLength, nullptr);
    bytes.resize(decodedLength);
    return bytes;
}

std::span<const unsigned char> textBytes(std::string_view text) {
    return {reinterpret_cast<const unsigned char*>(text.data()), text.size()};
}

bool equalsHex(std::span<const unsigned char> bytes, std::string_view expectedHex) {
    const auto expected = fromHex(expectedHex);
    return bytes.size() == expected.size() && std::equal(bytes.begin(), bytes.end(), expected.begin());
}

// Test vectors from draft-irtf-cfrg-cpace-21, Appendix B.3 (CPACE-RISTR255-SHA512).
void testCpaceVectors() {
    using namespace CpaceRistretto255;
    check(equalsHex(lengthValueConcatenate({textBytes("1234"), textBytes("5"), textBytes(""), textBytes("678")}),
                    "043132333401350003363738"),
          "CPace lv_cat test vector");

    const auto channelIdentifier = fromHex("0b415f696e69746961746f720b425f726573706f6e646572");
    const auto sessionId = fromHex("7e4b4791d6a8ef019b936c79fb7f2c57");
    const auto password = textBytes("Password");
    const SecureBuffer generatorInput = generatorString(password, channelIdentifier, sessionId);
    check(equalsHex({generatorInput.data(), generatorInput.size()},
                    "11435061636552697374726574746f3235350850617373776f726464"
                    "00000000000000000000000000000000000000000000000000000000"
                    "00000000000000000000000000000000000000000000000000000000"
                    "00000000000000000000000000000000000000000000000000000000"
                    "00000000000000000000000000000000180b415f696e69746961746f"
                    "720b425f726573706f6e646572107e4b4791d6a8ef019b936c79fb7f"
                    "2c57"),
          "CPace generator_string test vector");
    std::array<unsigned char, 64> generatorHash{};
    crypto_hash_sha512(generatorHash.data(), generatorInput.data(), generatorInput.size());
    check(equalsHex(generatorHash, "da6d3ddc8802fca9058755ffd3ebde08a9c2c74945901a258482a288b6663af0"
                                   "6bf645c93cd1c51512307199c80e84908916d983b34af77205f90851a657ee27"),
          "CPace generator hash test vector");

    SecureBuffer generator;
    check(calculateGenerator(password, channelIdentifier, sessionId, generator) &&
              equalsHex({generator.data(), generator.size()},
                        "222b6b195fe84b1652badb6f6a3ae3d24341e7306967f0b8115b40d5698c7e56"),
          "CPace generator point test vector");

    const auto scalarA = fromHex("da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08");
    const auto scalarB = fromHex("d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d");
    std::array<unsigned char, 32> shareA{}, shareB{}, sharedA{}, sharedB{};
    check(scalarMultiplyVerified(scalarA.data(), generator.data(), shareA.data()) &&
              equalsHex(shareA, "d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b9157"),
          "CPace Ya test vector");
    check(scalarMultiplyVerified(scalarB.data(), generator.data(), shareB.data()) &&
              equalsHex(shareB, "3ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7433f7258"),
          "CPace Yb test vector");
    check(scalarMultiplyVerified(scalarA.data(), shareB.data(), sharedA.data()) &&
              scalarMultiplyVerified(scalarB.data(), shareA.data(), sharedB.data()) && sharedA == sharedB &&
              equalsHex(sharedA, "80b69a8a76457ab6a4d7f887a4bf6b55a2f80ac19c333f917a05fc9887c8b40f"),
          "CPace shared secret K test vector");

    const SecureBuffer isk = intermediateSessionKey(sessionId, sharedA, shareA, textBytes("ADa"), shareB, textBytes("ADb"));
    check(equalsHex({isk.data(), isk.size()},
                    "b69effbf61b51d56401c0f65601abe428de8206feaaf0e32198896dcae7b35cd"
                    "2b38950a39dfd5d4a79164614c2984f7daa460b588c1e80c3fa2068af7900447"),
          "CPace ISK (initiator-responder) test vector");

    const auto vectorScalar = fromHex("7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88cf538a05");
    const auto validPoint = fromHex("2c3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
    const auto invalidPoint = fromHex("2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
    const std::vector<unsigned char> identityPoint(32, 0);
    std::array<unsigned char, 32> product{};
    check(scalarMultiplyVerified(vectorScalar.data(), validPoint.data(), product.data()) &&
              equalsHex(product, "7c13645fe790a468f62c39beb7388e541d8405d1ade69d1778c5fe3e7f6b600e"),
          "CPace scalar_mult_vfy valid input test vector");
    check(!scalarMultiplyVerified(vectorScalar.data(), invalidPoint.data(), product.data()),
          "CPace rejects invalid point encoding");
    check(!scalarMultiplyVerified(vectorScalar.data(), identityPoint.data(), product.data()),
          "CPace rejects identity point");
}

void testHandshake() {
    const auto password = textBytes("correct horse battery staple");
    ClientHandshake client(password);
    check(client.clientHello().size() == clientHelloBytes, "ClientHello has the documented size");
    auto server = respondToClientHello(client.clientHello(), password);
    check(server.has_value() && server->serverHello.size() == serverHelloBytes, "Server answers a valid ClientHello");
    check(serverHelloBytes < clientHelloBytes, "ServerHello is smaller than ClientHello (no amplification)");
    if (!server) return;
    auto clientSession = client.processServerHello(server->serverHello);
    check(clientSession.has_value(), "Client accepts ServerHello with the same password");
    if (!clientSession) return;
    check(isExpectedClientConfirm(clientSession->clientConfirmPacket, server->session), "Server accepts client confirmation");
    check(clientSession->shortAuthenticationString == server->session.shortAuthenticationString &&
              clientSession->shortAuthenticationString.size() == 7,
          "Both sides show the same check code");
    check(sodium_memcmp(clientSession->sendingKey.data(), server->session.receivingKey.data(), channelKeyBytes) == 0 &&
              sodium_memcmp(clientSession->receivingKey.data(), server->session.sendingKey.data(), channelKeyBytes) == 0,
          "Both sides derive matching directional keys");
    check(sodium_memcmp(clientSession->sendingKey.data(), clientSession->receivingKey.data(), channelKeyBytes) != 0,
          "The two directions use different keys");

    ClientHandshake wrongClient(textBytes("a different password"));
    auto serverForWrong = respondToClientHello(wrongClient.clientHello(), password);
    check(serverForWrong.has_value() && !wrongClient.processServerHello(serverForWrong->serverHello).has_value(),
          "Client rejects a server with a different password");
    auto wrongConfirm = server->session.clientConfirmPacket;
    wrongConfirm[5] ^= 1;
    check(!isExpectedClientConfirm(wrongConfirm, server->session), "Server rejects a wrong client confirmation");

    // Flipped bits anywhere in the ServerHello must be rejected (secrets are only consumed on success).
    ClientHandshake tamperClient(password);
    auto tamperServer = respondToClientHello(tamperClient.clientHello(), password);
    bool everyFlipRejected = true;
    for (std::size_t bitIndex = 0; bitIndex < serverHelloBytes * 8; bitIndex += 7) {
        auto tampered = tamperServer->serverHello;
        tampered[bitIndex / 8] ^= static_cast<unsigned char>(1u << (bitIndex % 8));
        if (tamperClient.processServerHello(tampered).has_value()) everyFlipRejected = false;
    }
    check(everyFlipRejected, "Client rejects tampered ServerHello bits");
    check(tamperClient.processServerHello(tamperServer->serverHello).has_value(),
          "Untampered ServerHello still accepted afterwards");

    std::vector<unsigned char> badVersion(client.clientHello().begin(), client.clientHello().end());
    badVersion[1] = 99;
    check(!respondToClientHello(badVersion, password).has_value(), "Server rejects unknown protocol version");
    check(!respondToClientHello(std::span(badVersion).first(100), password).has_value(), "Server rejects truncated ClientHello");
}

SecureBuffer randomKey() {
    SecureBuffer key(channelKeyBytes);
    randombytes_buf(key.data(), key.size());
    return key;
}

SecureBuffer copyOf(const SecureBuffer& source) {
    SecureBuffer copy(source.size());
    std::copy(source.data(), source.data() + source.size(), copy.data());
    return copy;
}

void testSecureChannel() {
    SecureBuffer keyAToB = randomKey(), keyBToA = randomKey();
    SecureChannel sideA(copyOf(keyAToB), copyOf(keyBToA));
    SecureChannel sideB(copyOf(keyBToA), copyOf(keyAToB));
    ChannelPlaintext message{}, received{};
    for (std::size_t index = 0; index < message.size(); ++index) message[index] = static_cast<unsigned char>(index);

    ChannelPacket packet0{}, packet1{}, packet2{};
    sideA.sealPacket(message, packet0);
    sideA.sealPacket(message, packet1);
    sideA.sealPacket(message, packet2);
    check(sideB.openPacket(packet1, received) && received == message, "Channel round trip");
    check(sideB.openPacket(packet0, received), "Channel accepts a packet that arrives late (reordered)");
    check(!sideB.openPacket(packet1, received), "Channel rejects a replayed packet");
    check(packet0 != packet1, "Same plaintext gives different ciphertext");

    bool everyFlipRejected = true;
    for (std::size_t bitIndex = 0; bitIndex < channelPacketBytes * 8; ++bitIndex) {
        auto tampered = packet2;
        tampered[bitIndex / 8] ^= static_cast<unsigned char>(1u << (bitIndex % 8));
        if (sideB.openPacket(tampered, received)) everyFlipRejected = false;
    }
    check(everyFlipRejected, "Channel rejects every single-bit modification");
    check(sideB.openPacket(packet2, received), "Untampered packet still accepted after tampering attempts");
    check(!sideB.openPacket(std::span(packet2).first(channelPacketBytes - 1), received), "Channel rejects short packet");
    check(!sideA.openPacket(packet2, received), "A side cannot open its own packets (direction keys differ)");

    ChannelPacket farAhead{};
    for (int count = 0; count < 70; ++count) sideA.sealPacket(message, farAhead);
    check(sideB.openPacket(farAhead, received), "Channel accepts a jump forward");
    check(!sideB.openPacket(packet0, received), "Channel rejects packets older than the replay window");

    // Key ratchet: cross an epoch boundary, then accept a late packet from the old epoch.
    SecureChannel ratchetSender(copyOf(keyAToB), copyOf(keyBToA));
    SecureChannel ratchetReceiver(copyOf(keyBToA), copyOf(keyAToB));
    ratchetSender.setSendingCounterForTest(packetsPerKeyEpoch - 2);
    ChannelPacket secondLastOfOldEpoch{}, lastOfOldEpoch{}, firstOfNewEpoch{};
    ratchetSender.sealPacket(message, secondLastOfOldEpoch);
    ratchetSender.sealPacket(message, lastOfOldEpoch);
    ratchetSender.sealPacket(message, firstOfNewEpoch);
    check(ratchetReceiver.openPacket(secondLastOfOldEpoch, received), "Receiver accepts end of epoch 0");
    check(ratchetReceiver.openPacket(firstOfNewEpoch, received) && received == message, "Receiver ratchets into epoch 1");
    check(ratchetReceiver.openPacket(lastOfOldEpoch, received), "Receiver accepts a late packet from the previous epoch");

    SecureChannel skipSender(copyOf(keyAToB), copyOf(keyBToA));
    SecureChannel skipReceiver(copyOf(keyBToA), copyOf(keyAToB));
    skipSender.setSendingCounterForTest(2 * packetsPerKeyEpoch);
    ChannelPacket twoEpochsAhead{};
    skipSender.sealPacket(message, twoEpochsAhead);
    check(!skipReceiver.openPacket(twoEpochsAhead, received), "Receiver rejects a packet two epochs ahead");

    SecureBuffer epoch1Key = deriveNextEpochKey(keyAToB);
    check(sodium_memcmp(epoch1Key.data(), keyAToB.data(), channelKeyBytes) != 0, "Ratchet produces a different key");
}

void testVoiceCodecConstantSize() {
    VoiceEncoder encoder;
    VoiceDecoder decoder;
    EncodedVoiceFrame encoded{};
    VoiceFrame silence{}, noise{}, loudTone{}, decoded{};
    for (int sample = 0; sample < samplesPerVoiceFrame; ++sample) {
        noise[sample] = static_cast<float>(randombytes_uniform(2001)) / 1000.0f - 1.0f;
        loudTone[sample] = 0.9f * std::sin(static_cast<float>(sample) * 0.1f);
    }
    bool allEncoded = true;
    for (int round = 0; round < 20; ++round) {
        for (const VoiceFrame* frame : {&silence, &noise, &loudTone}) allEncoded = allEncoded && encoder.encode(*frame, encoded);
    }
    check(allEncoded, "Opus encodes silence, noise and speech-like audio to exactly 80 bytes every frame");
    check(decoder.decode(encoded, decoded), "Opus decodes a frame");
    check(decoder.decode({}, decoded), "Opus conceals a lost frame");
    check(channelPlaintextBytes >= encodedVoiceFrameBytes + 2, "Voice frame fits in the fixed-size encrypted message");
    check(checkPasswordRules(11) != "" && checkPasswordRules(12) == "", "Password length rule (12 characters minimum)");
}

SecureBuffer passwordBuffer(std::string_view text) {
    SecureBuffer buffer(text.size());
    std::copy(text.begin(), text.end(), buffer.data());
    return buffer;
}

template <typename Condition>
bool waitUntil(Condition condition) {
    for (int attempt = 0; attempt < 200; ++attempt) {
        if (condition()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

std::size_t peerCount(CallSession& session) {
    std::lock_guard lock(session.peersMutex);
    return session.peers.size();
}

void testGroupCallOverLoopback() {
    const std::string password = "loopback test password";
    std::string error;
    std::unique_ptr<CallSession> host;
    std::uint16_t port = 0;
    for (int attempt = 0; attempt < 20 && !host; ++attempt) {
        port = static_cast<std::uint16_t>(40000 + randombytes_uniform(20000));
        host = CallSession::startHosting(port, passwordBuffer(password), error);
    }
    check(host != nullptr, "Host starts listening on loopback");
    if (!host) return;
    std::atomic<bool> stopHost = false;
    std::thread hostThread([&] { while (!stopHost) host->processIncomingPackets(10); });

    {
        // A ClientHello without a valid cookie must only get the small cookie reply, never the expensive answer.
        PeerAddress hostAddress;
        auto probe = UdpSocket::openForJoining("127.0.0.1", port, hostAddress, error);
        ClientHandshake handshake(textBytes(password));
        probe->sendTo(handshake.clientHello(), hostAddress);
        std::array<unsigned char, 2048> reply{};
        PeerAddress sender;
        const auto replyLength = probe->receive(reply, sender, 1000);
        check(replyLength && *replyLength == cookieReplyBytes && reply[0] == PacketType::CookieReply,
              "Host answers a cookie-less ClientHello with only a 17-byte cookie");
        check(!probe->receive(reply, sender, 300), "Host does no handshake work for a cookie-less ClientHello");
        handshake.setCookie(std::span<const unsigned char>(reply).subspan(1, cookieBytes));
        probe->sendTo(handshake.clientHello(), hostAddress);
        const auto answerLength = probe->receive(reply, sender, 5000);
        check(answerLength && *answerLength == serverHelloBytes && handshake.processServerHello(std::span(reply).first(*answerLength)),
              "Host answers once the cookie is echoed, and the cookie does not disturb the handshake");
    }

    auto joinerA = CallSession::startJoining("127.0.0.1", port, passwordBuffer(password), error);
    auto joinerB = CallSession::startJoining("::1", port, passwordBuffer(password), error);
    const std::atomic<bool> neverStop = false;
    check(joinerA && joinerA->performJoinHandshake(neverStop).empty(), "Participant A joins over IPv4");
    check(joinerB && joinerB->performJoinHandshake(neverStop).empty(), "Participant B joins over IPv6");
    check(waitUntil([&] { return peerCount(*host) == 2; }), "Host lists both participants");

    if (joinerA && joinerB && peerCount(*host) == 2) {
        const std::string codeA = joinerA->participantList().at(0).checkCode;
        const auto hostList = host->participantList();
        check(std::any_of(hostList.begin(), hostList.end(), [&](const ParticipantInfo& info) { return info.checkCode == codeA; }) &&
                  hostList[0].checkCode != hostList[1].checkCode,
              "Each participant has its own check code, matching the host's");

        EncodedVoiceFrame frame{};
        frame.fill(0x5A);
        {
            std::lock_guard lock(joinerA->peersMutex);
            joinerA->sendVoiceMessage(*joinerA->peers.front(), VoiceMessageKind::Audio, frame);
        }
        check(waitUntil([&] {
                  std::lock_guard lock(host->peersMutex);
                  return std::any_of(host->peers.begin(), host->peers.end(), [&](const auto& peer) {
                      return !peer->receivedFrames.empty() && peer->receivedFrames.front() == frame;
                  });
              }),
              "Host receives and decrypts participant audio");
        {
            std::lock_guard lock(host->peersMutex);
            for (auto& peer : host->peers) host->sendVoiceMessage(*peer, VoiceMessageKind::Audio, frame);
        }
        joinerB->processIncomingPackets(500);
        {
            std::lock_guard lock(joinerB->peersMutex);
            check(!joinerB->peers.front()->receivedFrames.empty() && joinerB->peers.front()->receivedFrames.front() == frame,
                  "Participant receives and decrypts host audio");
        }

        auto intruder = CallSession::startJoining("127.0.0.1", port, passwordBuffer("not the right password"), error);
        check(intruder && !intruder->performJoinHandshake(neverStop).empty(), "Joiner with a wrong password is refused");
        check(peerCount(*host) == 2, "Refused joiner is not added to the call");

        joinerA->sendHangUpToEveryone();
        check(waitUntil([&] { return peerCount(*host) == 1; }), "Host removes a participant who hangs up");
        host->sendHangUpToEveryone();
        joinerB->processIncomingPackets(500);
        check(!joinerB->endReason().empty(), "Participant notices when the host ends the call");
    }
    stopHost = true;
    hostThread.join();
}

// The full path the window uses: two CallWorkers (host and joiner) with real audio devices, muted
// so the test makes no sound. Without sound hardware the workers fall back to silent frames.
void testCallWorkersEndToEnd() {
    const std::string password = "end to end worker test";
    const auto port = static_cast<std::uint16_t>(40000 + randombytes_uniform(20000));
    CallWorker host, joiner;
    host.setMuted(true);
    joiner.setMuted(true);
    host.startHosting(port, passwordBuffer(password));
    check(waitUntil([&] { return host.snapshot().phase == CallPhase::InCall; }), "Worker: host reaches the call state");
    joiner.startJoining("localhost", port, passwordBuffer(password));
    const bool joined = waitUntil([&] { return joiner.snapshot().phase == CallPhase::InCall; });
    check(joined, "Worker: joiner connects (" + joiner.snapshot().message + ")");
    check(waitUntil([&] { return host.snapshot().participants.size() == 1; }), "Worker: host lists the joiner");
    // The joiner's list is filled in shortly after it reaches the call state, so wait for both.
    const bool bothListed = waitUntil([&] {
        return host.snapshot().participants.size() == 1 && joiner.snapshot().participants.size() == 1;
    });
    if (joined && bothListed) {
        check(joiner.snapshot().participants.at(0).checkCode == host.snapshot().participants.at(0).checkCode,
              "Worker: host and joiner show the same check code");
    }
    joiner.requestHangUp();
    check(joiner.waitUntilStopped(std::chrono::seconds(3)) && joiner.snapshot().phase == CallPhase::Idle,
          "Worker: joiner hangs up within 3 seconds");
    check(waitUntil([&] { return host.snapshot().participants.empty(); }), "Worker: host notices the joiner left");
    host.requestHangUp();
    check(host.waitUntilStopped(std::chrono::seconds(3)), "Worker: host stops within 3 seconds");
}

}  // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);  // keep results visible even if a sanitizer ends the process
    if (!initializeSecureProcess()) return 2;
    testCpaceVectors();
    testHandshake();
    testSecureChannel();
    testVoiceCodecConstantSize();
    testGroupCallOverLoopback();
    testCallWorkersEndToEnd();
    std::printf("\n%s: %d failed check(s)\n", failedCheckCount == 0 ? "ALL PASSED" : "FAILURES", failedCheckCount);
    return failedCheckCount == 0 ? 0 : 1;
}
