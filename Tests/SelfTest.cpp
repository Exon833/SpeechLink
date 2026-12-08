// SpeechLink - self-test. SPDX-License-Identifier: GPL-3.0-or-later
// Run: ./speechlink_selftest   (exit code 0 = every check passed)
#include "Audio/MicrophoneSources.hpp"
#include "Audio/VoiceCodec.hpp"
#include "Crypto/PasswordHandshake.hpp"
#include "Crypto/SecureChannel.hpp"
#include "Functions/CallWorker.hpp"
#include "Video/CameraCapture.hpp"
#include "Functions/DebugLog.hpp"
#include "Network/CallSession.hpp"
#include "UI/FontRenderer.hpp"
#include "Video/VideoCodec.hpp"
#include "Crypto/VideoEndToEnd.hpp"
#include "Network/VideoTransport.hpp"
#include "Network/UdpSocket.hpp"
#include "Android/AndroidPlatform.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <atomic>
#include <optional>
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
    for (std::size_t sample = 0; sample < noise.size(); ++sample) {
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
bool waitUntil(Condition condition, int timeLimitMilliseconds = 2000) {
    for (int attempt = 0; attempt < timeLimitMilliseconds / 10; ++attempt) {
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
                      return !peer->defaultStream.receivedFrames.empty() && peer->defaultStream.receivedFrames.front() == frame;
                  });
              }),
              "Host receives and decrypts participant audio");
        {
            // A joiner that ignores the rules asks for the host's microphone although the host never allowed it.
            std::vector<std::pair<ChannelPacket, PeerAddress>> crafted;
            {
                std::lock_guard lock(joinerA->peersMutex);
                joinerA->peers.front()->controlQueue.push_front(encodeControlMessage(ChooseMicrophoneMessage{hostParticipantId, 0, 0}));
                for (int frameNumber = 0; frameNumber < 5; ++frameNumber) joinerA->appendDueControlPacketsLocked(crafted);
                ChannelPacket sneaky{};
                if (joinerA->sealOtherMicrophoneAudioLocked(*joinerA->peers.front(), 0, frame, sneaky)) {
                    crafted.emplace_back(sneaky, joinerA->peers.front()->address);
                }
            }
            for (const auto& [packet, address] : crafted) joinerA->sendPacket(packet, address);
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            check(host->microphonesWantedFromMe() == 0, "Host ignores a microphone choice it never allowed");

            // Participant A allows choosing one microphone; B then picks it, first with a stale join generation.
            joinerA->setLocalProfile("Ana", true, 1, {"Mic X"});
            auto flushControl = [&](CallSession& joiner) {
                std::vector<std::pair<ChannelPacket, PeerAddress>> packets;
                {
                    std::lock_guard controlLock(joiner.peersMutex);
                    for (int frameNumber = 0; frameNumber < 10; ++frameNumber) joiner.appendDueControlPacketsLocked(packets);
                }
                for (const auto& [packet, address] : packets) joiner.sendPacket(packet, address);
            };
            flushControl(*joinerA);
            std::uint8_t idOfA = 0;
            JoinGeneration generationOfA = 0;
            const bool aAllows = waitUntil([&] {
                std::lock_guard hostLock(host->peersMutex);
                for (const auto& peer : host->peers) {
                    if (peer->profile.name != "Ana") continue;
                    idOfA = peer->participantId;
                    generationOfA = peer->joinGeneration;
                    return peer->profile.allowsMicrophoneChoice;
                }
                return false;
            });
            check(aAllows, "Host learns a participant's name and consent");
            auto wantedFromA = [&] {
                std::lock_guard hostLock(host->peersMutex);
                for (const auto& peer : host->peers) {
                    if (peer->participantId == idOfA) return host->microphonesWantedFromPeerLocked(*peer);
                }
                return std::uint8_t{0};
            };
            auto sendChoiceFromB = [&](JoinGeneration generation) {
                {
                    std::lock_guard joinerLock(joinerB->peersMutex);
                    joinerB->peers.front()->urgentControlMessages.push_back(
                        encodeControlMessage(ChooseMicrophoneMessage{idOfA, generation, 1, 0}));
                }
                flushControl(*joinerB);
            };
            sendChoiceFromB(static_cast<JoinGeneration>(generationOfA + 1));
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            check(wantedFromA() == 0, "A choice naming an earlier occupant of a reused id (wrong join generation) is ignored");
            sendChoiceFromB(generationOfA);
            check(waitUntil([&] { return wantedFromA() == 1; }), "The same choice with the right join generation is accepted");
            joinerA->setLocalProfile("Ana", false, 1, {});
            flushControl(*joinerA);
            check(waitUntil([&] { return wantedFromA() == 0; }), "Revoking consent drops the choice on the host");
            std::lock_guard lock(host->peersMutex);
            check(std::none_of(host->peers.begin(), host->peers.end(), [](const auto& peer) { return peer->otherMicrophoneStreams[0] != nullptr; }),
                  "Host drops audio from a microphone nobody was allowed to choose");
        }
        {
            std::lock_guard lock(host->peersMutex);
            for (auto& peer : host->peers) host->sendVoiceMessage(*peer, VoiceMessageKind::Audio, frame);
        }
        joinerB->processIncomingPackets(500);
        {
            std::lock_guard lock(joinerB->peersMutex);
            check(!joinerB->peers.front()->defaultStream.receivedFrames.empty() &&
                      joinerB->peers.front()->defaultStream.receivedFrames.front() == frame,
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
    host.startHosting(port, passwordBuffer(password), "Host Person");
    check(waitUntil([&] { return host.snapshot().phase == CallPhase::InCall; }), "Worker: host reaches the call state");
    joiner.startJoining("localhost", port, passwordBuffer(password), "Joiner");
    // Argon2id takes about a second per side on a phone, so joining may take a few seconds.
    const bool joined = waitUntil([&] { return joiner.snapshot().phase == CallPhase::InCall; }, 8000);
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

void testCallMessages() {
    const ControlMessage samples[] = {
        ProfileMessage{"Zoë 🎙", true, 7, 3},
        OwnDeviceMessage{7, 2, "Webcam C110 Mono"},
        RosterEntryMessage{5, 2, ProfileMessage{"Alice", false, 1, 0}},
        RosterDeviceMessage{5, OwnDeviceMessage{1, 7, "USB interface"}},
        RosterEndMessage{{0, 3, 5}},
        ChooseMicrophoneMessage{3, 4, 9, defaultMicrophoneChoice},
        MicrophoneDemandMessage{4, 0b101},
    };
    bool allRoundTrip = true;
    for (const ControlMessage& sample : samples) {
        const auto decoded = decodeControlMessage(encodeControlMessage(sample));
        allRoundTrip = allRoundTrip && decoded && encodeControlMessage(*decoded) == encodeControlMessage(sample);
    }
    check(allRoundTrip, "Every control message survives encoding and decoding");

    const auto rejected = [](ChannelPlaintext plaintext) { return !decodeControlMessage(plaintext).has_value(); };
    auto profile = encodeControlMessage(ProfileMessage{"Bob", true, 1, 2});
    auto tooLongName = profile;
    tooLongName[4] = static_cast<unsigned char>(maximumNameBytes + 1);
    auto badUtf8 = profile;
    badUtf8[5] = 0xC0;  // overlong lead byte
    auto controlCharacter = profile;
    controlCharacter[5] = 0x07;
    auto tooManyDevices = profile;
    tooManyDevices[3] = static_cast<unsigned char>(maximumSharedMicrophones + 1);
    auto badChoice = encodeControlMessage(ChooseMicrophoneMessage{1, 1, 1, 3});
    badChoice[5] = static_cast<unsigned char>(maximumSharedMicrophones);
    auto badParticipant = encodeControlMessage(RosterEntryMessage{1, 1, ProfileMessage{"x", false, 0, 0}});
    badParticipant[1] = static_cast<unsigned char>(maximumRosterParticipants);
    auto badRosterEnd = encodeControlMessage(RosterEndMessage{{1}});
    badRosterEnd[1] = static_cast<unsigned char>(maximumRosterParticipants + 1);
    ChannelPlaintext unknownKind{};
    unknownKind[0] = 0x7E;
    check(rejected(tooLongName) && rejected(badUtf8) && rejected(controlCharacter) && rejected(tooManyDevices) &&
              rejected(badChoice) && rejected(badParticipant) && rejected(badRosterEnd) && rejected(unknownKind),
          "Malformed control messages are rejected");
    check(!isDisplayableText("evil\xE2\x80\xAEtxt.exe") && !isDisplayableText("\xED\xA0\x80") && isDisplayableText("Gr\xC3\xBC\xC3\x9F" "e"),
          "Names with direction overrides, surrogates or bad UTF-8 are refused; normal names pass");
    check(!isDisplayableText("A\xE2\x80\x8Bna") && !isDisplayableText("\xEF\xBB\xBF" "Bo") && !isDisplayableText("x\xF3\xA0\x80\x81"),
          "Names with zero-width, byte-order-mark or tag characters are refused");
    check(isReservedName("Host") && isReservedName(" host ") && isReservedName("Participant 3") && !isReservedName("Hostess Ana") &&
              !isReservedName("Ana"),
          "Names imitating \"Host\" or \"Participant N\" are refused, similar real names are not");
    const std::string cut = truncateUtf8("ääääääääääääääääääääääääää", maximumNameBytes - 1);
    check(cut.size() <= maximumNameBytes - 1 && isDisplayableText(cut), "Long names are cut without splitting a character");
    const auto longName = decodeControlMessage(encodeControlMessage(ProfileMessage{std::string(80, 'n'), false, 0, 0}));
    check(longName && std::get<ProfileMessage>(*longName).name.size() == maximumNameBytes, "Over-long names are cut to 32 bytes");
}

void testMicrophoneListing() {
    const auto sources = listMicrophoneSources(maximumSharedMicrophones);
    if (sources.empty()) {
        std::printf("[SKIP] No microphone list (no PulseAudio/PipeWire server, or no Android activity): not checked\n");
        return;
    }
    const bool noMonitors = std::none_of(sources.begin(), sources.end(), [](const MicrophoneSource& source) {
        return source.internalName.ends_with(".monitor") || source.description.starts_with("Monitor of");
    });
    check(noMonitors && sources.size() <= maximumSharedMicrophones,
          std::format("Microphone list has {} real microphone(s) and no speaker monitors", sources.size()));
    NamedMicrophoneCapture capture(sources.front().internalName);  // local only, nothing is sent or kept
    VoiceFrame frame{};
    check(waitUntil([&] { return capture.takeFrame(frame); }), "Recording from a named microphone delivers 20 ms frames");
}

std::optional<ParticipantInfo> findParticipant(CallWorker& worker, const std::string& name) {
    for (const ParticipantInfo& participant : worker.snapshot().participants) {
        if (participant.name == name) return participant;
    }
    return std::nullopt;
}

// Names and microphone choices, end to end, with made-up microphone lists (recording them fails
// harmlessly; this checks who may choose what, not the sound).
void testMicrophoneChoiceEndToEnd() {
    const std::string password = "microphone choice test";
    const auto port = static_cast<std::uint16_t>(40000 + randombytes_uniform(20000));
    CallWorker host, joiner;
    host.setMuted(true);
    joiner.setMuted(true);
    const std::vector<MicrophoneSource> testMicrophones{{"test.source.a", "Test Mic A"}, {"test.source.b", "Test Mic B"}};
    host.setMicrophoneSourcesForTest(testMicrophones);
    joiner.setMicrophoneSourcesForTest(testMicrophones);
    host.startHosting(port, passwordBuffer(password), "Ana");
    waitUntil([&] { return host.snapshot().phase == CallPhase::InCall; });
    joiner.startJoining("127.0.0.1", port, passwordBuffer(password), "Bo");
    check(waitUntil([&] { return findParticipant(host, "Bo").has_value(); }, 6000), "Sharing: host sees the joiner's name");
    check(waitUntil([&] { return findParticipant(joiner, "Ana").has_value(); }, 6000), "Sharing: joiner sees the host's name");

    // Without consent, nothing is listed and a choice changes nothing.
    joiner.chooseMicrophone(hostParticipantId, 1);
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    const auto anaBeforeConsent = findParticipant(joiner, "Ana");
    check(anaBeforeConsent && anaBeforeConsent->microphones.empty() && host.snapshot().microphonesOthersHear.empty(),
          "Sharing: without consent no microphones are listed and choosing has no effect");

    host.setAllowMicrophoneChoice(true);
    check(waitUntil([&] { const auto ana = findParticipant(joiner, "Ana"); return ana && ana->microphones.size() == 2; }, 8000),
          "Sharing: after consent the joiner sees the host's two microphones");
    joiner.chooseMicrophone(hostParticipantId, 1);
    check(waitUntil([&] {
              const auto heard = host.snapshot().microphonesOthersHear;
              return heard.size() == 1 && heard[0] == "Test Mic B";
          }, 4000),
          "Sharing: the joiner's choice reaches the host, which shows which microphone is listened to");
    check(waitUntil([&] { const auto ana = findParticipant(joiner, "Ana"); return ana && ana->chosenMicrophone == 1; }),
          "Sharing: joiner shows its choice");

    host.setAllowMicrophoneChoice(false);
    check(waitUntil([&] { return host.snapshot().microphonesOthersHear.empty(); }, 1000),
          "Sharing: revoking consent stops it at once");
    check(waitUntil([&] {
              const auto ana = findParticipant(joiner, "Ana");
              return ana && ana->microphones.empty() && ana->chosenMicrophone == defaultMicrophoneChoice;
          }, 8000),
          "Sharing: after revoking, the joiner is back on the default microphone");

    // The other direction: the host chooses one of the joiner's microphones.
    joiner.setAllowMicrophoneChoice(true);
    check(waitUntil([&] { const auto bo = findParticipant(host, "Bo"); return bo && bo->microphones.size() == 2; }, 8000),
          "Sharing: after the joiner's consent the host sees the joiner's microphones");
    const auto bo = findParticipant(host, "Bo");
    if (bo) host.chooseMicrophone(bo->participantId, 0);
    check(waitUntil([&] {
              const auto heard = joiner.snapshot().microphonesOthersHear;
              return heard.size() == 1 && heard[0] == "Test Mic A";
          }, 4000),
          "Sharing: the host's choice reaches the joiner");
    joiner.requestHangUp();
    host.requestHangUp();
    check(joiner.waitUntilStopped(std::chrono::seconds(3)) && host.waitUntilStopped(std::chrono::seconds(3)),
          "Sharing: both stop cleanly");
}

void testFontRenderer() {
    const std::span<const unsigned char> fontFile(embeddedFontData, embeddedFontSize);
    std::optional<TrueTypeFont> font;
    try {
        font.emplace(fontFile, 40.0f / 3.0f);
    } catch (const std::exception&) {
    }
    check(font.has_value(), "The embedded JetBrains Mono font loads");
    if (!font) return;
    check(std::fabs(font->advanceFor(U'A') - 8.0f) < 0.01f && std::fabs(font->advanceFor(U' ') - 8.0f) < 0.01f,
          "Every character is exactly 8 pixels wide at the chosen size");
    // Thin strokes (about 1.3 px at this size) are spread over two pixels; a full block must come out solid.
    const GlyphBitmap& letterA = font->glyphFor(U'A');
    const GlyphBitmap& fullBlock = font->glyphFor(U'\u2588');
    const bool letterHasSmoothEdges = std::any_of(letterA.coverage.begin(), letterA.coverage.end(), [](std::uint8_t c) { return c > 0 && c < 255; });
    const bool letterIsDark = *std::max_element(letterA.coverage.begin(), letterA.coverage.end()) > 200;
    const auto solidCount = std::count(fullBlock.coverage.begin(), fullBlock.coverage.end(), std::uint8_t{255});
    check(letterA.width > 3 && letterA.height > 6 && letterHasSmoothEdges && letterIsDark &&
              solidCount > static_cast<long>(fullBlock.coverage.size() * 3 / 4),
          "Letters get smooth (anti-aliased) edges and filled shapes come out solid");
    check(font->glyphFor(U' ').coverage.empty(), "A space draws nothing");
    check(font->glyphFor(U'é').top > font->glyphFor(U'e').top, "Accented letters (built from several pieces) get their accent");
    check(!font->glyphFor(U'中').coverage.empty(), "Characters the font lacks show the font's 'missing' box");

    std::string text = "A\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80";
    text += '\xFF';
    std::vector<char32_t> decoded;
    std::size_t position = 0;
    for (char32_t codePoint = 0; nextCodePoint(text, position, codePoint);) decoded.push_back(codePoint);
    check(decoded == std::vector<char32_t>{U'A', U'é', U'€', U'\U0001F600', U'�'},
          "UTF-8 is decoded character by character; broken bytes become U+FFFD");

    // A damaged font must never crash the program: it may refuse to load or draw nothing, nothing worse.
    bool survived = true;
    for (int round = 0; round < 200; ++round) {
        std::vector<unsigned char> damaged(fontFile.begin(), fontFile.end());
        for (int change = 0; change < 40; ++change) {
            damaged[randombytes_uniform(static_cast<std::uint32_t>(damaged.size()))] = static_cast<unsigned char>(randombytes_uniform(256));
        }
        if (round % 50 == 0) damaged.resize(randombytes_uniform(static_cast<std::uint32_t>(damaged.size())));
        try {
            TrueTypeFont broken(damaged, 40.0f / 3.0f);
            for (const char32_t codePoint : {U'A', U'g', U'é', U'€', U'@'}) {
                (void)broken.glyphFor(codePoint);
                (void)broken.advanceFor(codePoint);
            }
        } catch (const std::exception&) {
        } catch (...) {
            survived = false;
        }
    }
    check(survived, "200 randomly damaged fonts are handled without crashing");
}

void testVideoTransport() {
    std::vector<std::uint8_t> frameData(5000);
    for (std::size_t index = 0; index < frameData.size(); ++index) frameData[index] = static_cast<std::uint8_t>(index * 7);
    const auto fragments = splitVideoFrame(frameData, 1, true);
    check(fragments.size() == 5 && std::all_of(fragments.begin(), fragments.end(), [](const VideoPlaintext& p) { return p.size() == 1024; }),
          "Video frames are split into fixed 1024-byte pieces");
    VideoReassembler reassembler;
    std::optional<ReassembledVideoFrame> rebuilt;
    for (auto it = fragments.rbegin(); it != fragments.rend(); ++it) rebuilt = reassembler.addFragment(*it);  // out of order
    check(rebuilt && rebuilt->encoded == frameData && rebuilt->keyframe, "Video frames are rebuilt exactly, in any order");

    // After a lost piece, frames that build on it are held back until a key frame, and a key frame is requested.
    const auto deltaWithGap = splitVideoFrame(frameData, 2, false);
    reassembler.addFragment(deltaWithGap[0]);  // the rest of frame 2 is "lost"
    const auto nextDelta = splitVideoFrame(std::vector<std::uint8_t>(100, 1), 3, false);
    check(!reassembler.addFragment(nextDelta[0]).has_value() && reassembler.takeLossNotice(),
          "After a loss nothing is decoded until a key frame, and the viewer asks for one");
    check(reassembler.addFragment(splitVideoFrame(std::vector<std::uint8_t>(100, 2), 4, true)[0]).has_value(),
          "A key frame restarts the picture");

    VideoPlaintext malformed = fragments[0];
    malformed[6] = 9;  // piece index beyond the piece count
    VideoPlaintext tooLong = fragments[0];
    tooLong[9] = 0xFF;  // payload length beyond the packet
    VideoReassembler fresh;
    check(!fresh.addFragment(malformed) && !fresh.addFragment(tooLong) && !fresh.addFragment(videoPaddingPlaintext()),
          "Malformed video pieces and padding are ignored");
    check(splitVideoFrame(std::vector<std::uint8_t>(300000), 5, false).empty(), "Frames too large to send are refused");

    VideoPacer pacer(100);
    const auto start = std::chrono::steady_clock::now();
    pacer.takeDuePackets(start);
    pacer.queueFrame(splitVideoFrame(frameData, 6, true));
    const auto sent = pacer.takeDuePackets(start + std::chrono::milliseconds(150));
    const auto realPieces = std::count_if(sent.begin(), sent.end(), [](const VideoPlaintext& p) { return p[0] == VideoMessageKind::Fragment; });
    check(sent.size() == 15 && realPieces == 5, "The pacer sends a constant 100 packets/s: 5 real pieces then padding in 150 ms");
    check(!pacer.queueFrame(std::vector<VideoPlaintext>(150, videoPaddingPlaintext())), "The pacer refuses more than one second of backlog");

    VideoQuality quality{320, 240, 15};
    VideoFrameI420 picture;
    picture.resize(320, 240);
    for (int index = 0; index < 320 * 240; ++index) picture.luma()[index] = static_cast<std::uint8_t>(index % 251);
    std::fill(picture.planes.begin() + 320 * 240, picture.planes.end(), std::uint8_t{128});
    VideoEncoder encoder(quality);
    VideoDecoder decoder;
    std::vector<std::uint8_t> encoded;
    bool keyframe = false;
    RgbImage decoded;
    check(encoder.encode(picture, true, encoded, keyframe) && keyframe && decoder.decode(encoded, decoded) && decoded.width == 320 &&
              decoded.height == 240,
          "VP8 encodes a picture and decodes it back at the same size");
    check(!decoder.decode(std::vector<std::uint8_t>(64, 0xAB), decoded), "Damaged video data is refused by the decoder");
    // A key frame header that declares 16000x16000 pixels is refused before the decoder allocates anything.
    std::vector<std::uint8_t> hugeHeader(256, 0);
    const std::uint8_t keyframeHeader[] = {0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x3E, 0x80, 0x3E};
    std::copy(std::begin(keyframeHeader), std::end(keyframeHeader), hugeHeader.begin());
    check(!decoder.decode(hugeHeader, decoded), "A video frame declaring a huge picture size is refused before decoding");
    VideoReassembler jumping;
    jumping.addFragment(splitVideoFrame(std::vector<std::uint8_t>(50, 1), 1, true)[0]);
    check(jumping.addFragment(splitVideoFrame(std::vector<std::uint8_t>(50, 2), 900000, true)[0]).has_value(),
          "A big jump in frame numbers resynchronizes on the next key frame instead of freezing the picture");
}

std::optional<std::uint8_t> participantIdOf(CallWorker& worker, const std::string& name) {
    for (const ParticipantInfo& participant : worker.snapshot().participants) {
        if (participant.name == name) return participant.participantId;
    }
    return std::nullopt;
}

// Camera end to end: a joiner with a test camera, a host who wants to watch it.
void testCameraEndToEnd() {
    const std::string password = "camera end to end test";
    const auto port = static_cast<std::uint16_t>(40000 + randombytes_uniform(20000));
    CallWorker host, joiner;
    host.setMuted(true);
    joiner.setMuted(true);
    joiner.useTestCameraForTest();
    host.startHosting(port, passwordBuffer(password), "Hosting Hana");
    waitUntil([&] { return host.snapshot().phase == CallPhase::InCall; });
    joiner.startJoining("127.0.0.1", port, passwordBuffer(password), "Joining Jo");
    const bool connected = waitUntil([&] { return participantIdOf(host, "Joining Jo").has_value(); }, 8000);
    check(connected, "Camera: joiner connected");
    if (!connected) return;
    const std::uint8_t joinerId = *participantIdOf(host, "Joining Jo");

    CameraSettings cameraOnForNobody;
    cameraOnForNobody.cameraOn = true;
    joiner.setCameraSettings(cameraOnForNobody);
    host.watchCamera(joinerId);
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    check(!host.snapshot().watchedCamera && joiner.snapshot().myCameraWatchers == 0 && joiner.snapshot().ownCameraPreview,
          "Camera: without permission the host gets no picture and the joiner sends nothing (but sees its own preview)");

    CameraSettings cameraOnForHost = cameraOnForNobody;
    cameraOnForHost.allowedViewers = {{hostParticipantId, 0}};
    joiner.setCameraSettings(cameraOnForHost);
    check(waitUntil([&] { const auto picture = host.snapshot().watchedCamera; return picture && picture->width == 320; }, 6000),
          "Camera: once allowed, the host sees the joiner's camera");
    check(joiner.snapshot().myCameraWatchers == 1, "Camera: the joiner sees that one person is watching");

    joiner.setCameraSettings(cameraOnForNobody);
    check(waitUntil([&] { return joiner.snapshot().myCameraWatchers == 0; }, 3000), "Camera: revoking permission stops the video");
    joiner.requestHangUp();
    host.requestHangUp();
    check(joiner.waitUntilStopped(std::chrono::seconds(3)) && host.waitUntilStopped(std::chrono::seconds(3)), "Camera: both stop cleanly");
}

void testCameraListing() {
    const auto cameras = listCameras();
    if (cameras.empty()) {
        std::printf("[SKIP] No camera: camera listing not checked\n");
        return;
    }
    check(std::all_of(cameras.begin(), cameras.end(), [](const CameraDevice& camera) { return !camera.name.empty(); }),
          std::format("Found {} camera(s), metadata devices left out", cameras.size()));
}

void testVideoEndToEnd() {
    const VideoKeyPair alice = generateVideoKeyPair(), bob = generateVideoKeyPair(), host = generateVideoKeyPair();
    const SecureBuffer aliceSide = deriveVideoPairKey(alice, bob.publicKey), bobSide = deriveVideoPairKey(bob, alice.publicKey);
    check(!aliceSide.empty() && aliceSide.size() == bobSide.size() &&
              sodium_memcmp(aliceSide.data(), bobSide.data(), aliceSide.size()) == 0,
          "Video: both people of a pair derive the same pair key");
    check(!videoVerificationCode(alice.publicKey, bob.publicKey).empty() &&
              videoVerificationCode(alice.publicKey, bob.publicKey) == videoVerificationCode(bob.publicKey, alice.publicKey) &&
              videoVerificationCode(alice.publicKey, bob.publicKey) != videoVerificationCode(alice.publicKey, host.publicKey),
          "Video: both see the same video code, and a swapped key (a host in the middle) changes it");
    check(videoVerificationCode(alice.publicKey, bob.publicKey).size() == 23, "Video: the video code has 20 characters (100 bits)");
    SecureBuffer streamKey(videoKeyBytes);
    randombytes_buf(streamKey.data(), streamKey.size());
    const auto wrapped = wrapStreamKey(aliceSide, streamKey, 7, alice.publicKey, bob.publicKey);
    const auto unwrapped = unwrapStreamKey(bobSide, wrapped, 7, alice.publicKey, bob.publicKey);
    check(unwrapped && sodium_memcmp(unwrapped->data(), streamKey.data(), videoKeyBytes) == 0, "Video: a stream key reaches the allowed viewer");
    check(!unwrapStreamKey(deriveVideoPairKey(host, alice.publicKey), wrapped, 7, alice.publicKey, host.publicKey) &&
              !unwrapStreamKey(bobSide, wrapped, 8, alice.publicKey, bob.publicKey),
          "Video: anyone else, or the same key under another epoch, cannot open it");
    check(!unwrapStreamKey(aliceSide, wrapped, 7, bob.publicKey, alice.publicKey),
          "Video: a wrapped key reflected back to its sender is refused (direction is bound)");
    const std::vector<std::uint8_t> frame(500, 0x42);
    auto protectedFrame = encryptVideoFrame(streamKey, 7, 99, true, frame);
    check(protectedFrameEpoch(protectedFrame) == 7 &&
              decryptVideoFrame(*unwrapped, 99, true, protectedFrame) == std::optional<std::vector<std::uint8_t>>(frame),
          "Video: a frame decrypts with the stream key");
    auto tampered = protectedFrame;
    tampered[100] ^= 1;
    check(!decryptVideoFrame(*unwrapped, 99, true, tampered) && !decryptVideoFrame(*unwrapped, 100, true, protectedFrame) &&
              !decryptVideoFrame(*unwrapped, 99, false, protectedFrame),
          "Video: changed bytes, frame numbers or key-frame flags are detected");
}

// Three people: Ana shares her camera only with Bo; the host relays it but must not be able to read it.
void testHostCannotSeeVideo() {
    const std::string password = "host cannot see this";
    const auto port = static_cast<std::uint16_t>(40000 + randombytes_uniform(20000));
    CallWorker host, ana, bo;
    for (CallWorker* worker : {&host, &ana, &bo}) worker->setMuted(true);
    ana.useTestCameraForTest();
    host.startHosting(port, passwordBuffer(password), "Relay Host");
    waitUntil([&] { return host.snapshot().phase == CallPhase::InCall; });
    ana.startJoining("127.0.0.1", port, passwordBuffer(password), "Ana");
    bo.startJoining("127.0.0.1", port, passwordBuffer(password), "Bo");
    const bool everyoneThere = waitUntil([&] {
        return participantIdOf(host, "Ana") && participantIdOf(host, "Bo") && participantIdOf(ana, "Bo") && participantIdOf(bo, "Ana");
    }, 10000);
    check(everyoneThere, "E2E video: three people connected");
    if (!everyoneThere) return;
    ParticipantInfo boAsSeenByAna, anaAsSeenByBo;
    for (const auto& person : ana.snapshot().participants) if (person.name == "Bo") boAsSeenByAna = person;
    for (const auto& person : bo.snapshot().participants) if (person.name == "Ana") anaAsSeenByBo = person;
    check(!boAsSeenByAna.videoCode.empty() && boAsSeenByAna.videoCode == anaAsSeenByBo.videoCode,
          "E2E video: Ana and Bo see the same video code for each other");

    CameraSettings onlyBo;
    onlyBo.cameraOn = true;
    onlyBo.allowedViewers = {{boAsSeenByAna.participantId, boAsSeenByAna.joinGeneration}};
    ana.setCameraSettings(onlyBo);
    bo.watchCamera(anaAsSeenByBo.participantId);
    host.watchCamera(*participantIdOf(host, "Ana"));
    check(waitUntil([&] { const auto picture = bo.snapshot().watchedCamera; return picture && picture->width == 320; }, 8000),
          "E2E video: Bo sees Ana's camera through the host");
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    check(host.snapshot().knownVideoKeys == 0 && !host.snapshot().watchedCamera,
          "E2E video: the host relays Ana's video but holds no key to it and shows nothing");
    for (CallWorker* worker : {&bo, &ana, &host}) worker->requestHangUp();
    check(bo.waitUntilStopped(std::chrono::seconds(3)) && ana.waitUntilStopped(std::chrono::seconds(3)) &&
              host.waitUntilStopped(std::chrono::seconds(3)),
          "E2E video: everyone stops cleanly");
}

// Plain code written for Android, checked on every platform: camera pictures, on-screen keyboard text,
// and address text (libc++ formats a char array at its full length, NUL bytes included).
void testPlatformConversions() {
    // A 4x2 sensor picture whose brightness is 10 * row + column; colour planes interleaved (pixel stride 2).
    std::vector<std::uint8_t> luma{0, 1, 2, 3, 10, 11, 12, 13}, colour{100, 200, 101, 201};
    CameraPlanes planes;
    planes.width = 4;
    planes.height = 2;
    planes.luma = luma;
    planes.chromaBlue = std::span<const std::uint8_t>(colour).first(3);
    planes.chromaRed = std::span<const std::uint8_t>(colour).subspan(1);
    planes.lumaRowStride = 4;
    planes.chromaRowStride = 4;
    planes.chromaPixelStride = 2;
    VideoFrameI420 upright;
    upright.resize(2, 4);
    const bool turned = convertCameraPlanesToI420(planes, 90, upright);
    check(turned && std::vector<std::uint8_t>(upright.planes.begin(), upright.planes.begin() + 8) ==
                        std::vector<std::uint8_t>{10, 0, 11, 1, 12, 2, 13, 3} &&
              upright.chromaBlue()[0] == 100 && upright.chromaBlue()[1] == 101 && upright.chromaRed()[1] == 201,
          "Camera: a sideways phone picture is turned upright (90 degrees), colours included");
    const bool turnedBack = convertCameraPlanesToI420(planes, 270, upright);
    check(turnedBack && upright.luma()[0] == 3 && upright.luma()[1] == 13 && upright.luma()[7] == 10,
          "Camera: and the other way round (270 degrees)");
    VideoFrameI420 square;
    square.resize(2, 2);
    check(convertCameraPlanesToI420(planes, 0, square) && square.luma()[0] == 1 && square.luma()[1] == 2 && square.luma()[2] == 11,
          "Camera: a wider picture is cropped to its middle, not squeezed");
    auto shortLuma = planes;
    shortLuma.luma = std::span<const std::uint8_t>(luma).first(7);
    auto wideStride = planes;
    wideStride.lumaRowStride = 1000;  // the second row would start past the end
    auto zeroStride = planes;
    zeroStride.lumaRowStride = 0;
    VideoFrameI420 untouched;
    untouched.resize(2, 4);
    check(!convertCameraPlanesToI420(shortLuma, 90, untouched) && !convertCameraPlanesToI420(wideStride, 0, untouched) &&
              !convertCameraPlanesToI420(zeroStride, 0, untouched) && !convertCameraPlanesToI420(planes, 45, untouched) &&
              std::all_of(untouched.planes.begin(), untouched.planes.end(), [](std::uint8_t value) { return value == 0; }),
          "Camera: planes too small for their strides, or odd rotations, are refused without reading past them");

    using AndroidPlatform::InputEvent;
    std::array<InputEvent, 4> events{};
    const std::string typed = std::string("ab\x07" "c\x7F") + "\xC3\xA9";  // a, b, BEL, c, DEL, e-acute
    std::size_t count = AndroidPlatform::textToInputEvents(typed, events);
    check(count == 1 && std::string_view(events[0].text.data(), events[0].textLength) == "abc\xC3\xA9",
          "Keyboard text: control characters are dropped, the rest is kept");
    const std::string euroAtEdge = std::string(47, 'x') + "\xE2\x82\xAC";
    count = AndroidPlatform::textToInputEvents(euroAtEdge, events);
    check(count == 2 && events[0].textLength == 47 && std::string_view(events[1].text.data(), events[1].textLength) == "\xE2\x82\xAC",
          "Keyboard text: long text is split between characters, never inside one");
    const std::string cutOff = "x\xE2\x82";
    check(AndroidPlatform::textToInputEvents(cutOff, events) == 1 && events[0].textLength == 1 &&
              AndroidPlatform::textToInputEvents(std::string(500, 'y'), std::span(events).first(2)) == 2,
          "Keyboard text: a cut-off last character is dropped, and a full event list stops cleanly");
    const std::string broken = std::string("a\xC3") + "\x01" + "b\x80\xFF" + "\xE2\x82" + "c";  // bad sequences around a, b, c
    check(AndroidPlatform::textToInputEvents(broken, events) == 1 && std::string_view(events[0].text.data(), events[0].textLength) == "abc",
          "Keyboard text: broken UTF-8 (missing continuation bytes, stray bytes) never passes, not even a hidden control byte");

    PeerAddress address;
    sockaddr_in ipv4{};
    ipv4.sin_family = AF_INET;
    ipv4.sin_port = htons(5000);
    inet_pton(AF_INET, "127.0.0.1", &ipv4.sin_addr);
    std::memcpy(&address.storage, &ipv4, sizeof ipv4);
    address.length = sizeof ipv4;
    check(address.toString() == "127.0.0.1:5000", "Addresses are shown without stray NUL bytes");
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
    testCallMessages();
    testMicrophoneListing();
    testMicrophoneChoiceEndToEnd();
    testFontRenderer();
    testVideoTransport();
    testCameraListing();
    testCameraEndToEnd();
    testVideoEndToEnd();
    testHostCannotSeeVideo();
    testPlatformConversions();
    std::printf("\n%s: %d failed check(s)\n", failedCheckCount == 0 ? "ALL PASSED" : "FAILURES", failedCheckCount);
    return failedCheckCount == 0 ? 0 : 1;
}
