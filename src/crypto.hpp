#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace fileshare {

using Sha256Digest = std::array<uint8_t, 32>;
using Key32 = std::array<uint8_t, 32>;
using Nonce12 = std::array<uint8_t, 12>;
using Tag16 = std::array<uint8_t, 16>;

class Sha256 {
public:
    Sha256();
    void update(const uint8_t* data, size_t len);
    void update(const char* data, size_t len);
    Sha256Digest finalize();

    static Sha256Digest hash_bytes(const uint8_t* data, size_t len);
    static bool hash_file(const std::filesystem::path& path, Sha256Digest& out_digest,
                          uint64_t max_bytes = UINT64_MAX);
    static std::string to_hex(const Sha256Digest& digest);
    static bool from_hex(const std::string& hex, Sha256Digest& out_digest);

private:
    void transform(const uint8_t block[64]);

    uint32_t state_[8];
    uint64_t bit_count_;
    uint8_t buffer_[64];
    size_t buffer_len_;
    bool finalized_;
};

uint32_t crc32_compute(const uint8_t* data, size_t len);
uint32_t crc32_compute(const char* data, size_t len);

// Cryptographically secure OS randomness (Linux getrandom / /dev/urandom)
bool random_bytes(uint8_t* dst, size_t len);

// Constant-time memory comparison
bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t len);

// HMAC-SHA256 & HKDF-SHA256 (RFC 5869)
Sha256Digest hmac_sha256(const uint8_t* key, size_t key_len,
                         const uint8_t* data, size_t data_len);
void hkdf_sha256(const uint8_t* salt, size_t salt_len,
                 const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* okm, size_t okm_len);

// X25519 Diffie-Hellman (RFC 7748)
Key32 x25519_public_from_private(const Key32& priv);
// Returns false if shared secret is all-zero (low-order point)
bool x25519_shared_secret(const Key32& priv, const Key32& peer_pub, Key32& out_shared);

// ChaCha20-Poly1305 AEAD (RFC 8439)
// Supports in-place encryption/decryption (dst == src).
void chacha20_poly1305_encrypt(const Key32& key, const Nonce12& nonce,
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* plaintext, size_t len,
                               uint8_t* ciphertext, Tag16& out_tag);

bool chacha20_poly1305_decrypt(const Key32& key, const Nonce12& nonce,
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* ciphertext, size_t len,
                               const Tag16& tag, uint8_t* plaintext);

// Helper: builds a 12-byte nonce from a 64-bit monotonic frame counter (big-endian).
Nonce12 make_counter_nonce(uint64_t counter);

}  // namespace fileshare
