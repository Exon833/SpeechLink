// SpeechLink - memory for secrets. SPDX-License-Identifier: GPL-3.0-or-later
#include "Functions/SecureMemory.hpp"

#include "Functions/DebugLog.hpp"

#include <new>
#include <sodium.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <utility>

SecureBuffer::SecureBuffer(std::size_t requestedByteCount) {
    if (requestedByteCount == 0) return;
    bytes = static_cast<unsigned char*>(sodium_malloc(requestedByteCount));
    if (bytes == nullptr) throw std::bad_alloc();
    byteCount = requestedByteCount;
    sodium_memzero(bytes, byteCount);
}

SecureBuffer::~SecureBuffer() {
    sodium_free(bytes);  // wipes the memory before releasing it; accepts nullptr
}

SecureBuffer::SecureBuffer(SecureBuffer&& other) noexcept
    : bytes(std::exchange(other.bytes, nullptr)), byteCount(std::exchange(other.byteCount, 0)) {}

SecureBuffer& SecureBuffer::operator=(SecureBuffer&& other) noexcept {
    if (this != &other) {
        sodium_free(bytes);
        bytes = std::exchange(other.bytes, nullptr);
        byteCount = std::exchange(other.byteCount, 0);
    }
    return *this;
}

void SecureBuffer::wipe() {
    if (bytes != nullptr) sodium_memzero(bytes, byteCount);
}

bool initializeSecureProcess() {
    // Core dumps would copy key material to disk; PR_SET_DUMPABLE=0 also blocks
    // other non-root processes of the same user from attaching a debugger to read memory.
    const rlimit noCoreDumps{0, 0};
    if (setrlimit(RLIMIT_CORE, &noCoreDumps) != 0) logWarning("Could not disable core dumps");
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) logWarning("Could not mark the process as non-dumpable");
    if (sodium_init() < 0) {
        logError("libsodium failed to initialize");
        return false;
    }
    logDebug("libsodium {} initialized", sodium_version_string());
    return true;
}
