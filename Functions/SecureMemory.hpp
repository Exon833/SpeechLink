// SpeechLink - memory for secrets. SPDX-License-Identifier: GPL-3.0-or-later
//
// SecureBuffer holds keys and passwords. Its memory comes from sodium_malloc: it is
// locked so it never reaches swap, surrounded by guard pages that crash on overflow,
// and wiped when the buffer is destroyed. It cannot be copied, so no stray copies exist.
#pragma once

#include <cstddef>

class SecureBuffer {
public:
    SecureBuffer() = default;
    explicit SecureBuffer(std::size_t byteCount);  // filled with zeros
    ~SecureBuffer();
    SecureBuffer(SecureBuffer&& other) noexcept;
    SecureBuffer& operator=(SecureBuffer&& other) noexcept;
    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    unsigned char* data() { return bytes; }
    const unsigned char* data() const { return bytes; }
    std::size_t size() const { return byteCount; }
    bool empty() const { return byteCount == 0; }
    void wipe();  // sets every byte to zero, keeps the size

private:
    unsigned char* bytes = nullptr;
    std::size_t byteCount = 0;
};

// Must be called once at startup before any crypto. Returns false if libsodium cannot start.
// Also turns off core dumps so a crash can never write keys to disk.
bool initializeSecureProcess();
