#include "crypto.hpp"

#include <sys/random.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace fileshare {

namespace {

constexpr uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}

inline uint32_t load32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store32_le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline uint64_t load64_le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

inline void store64_le(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
    }
}

std::array<uint32_t, 256> make_crc32_table() {
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int j = 0; j < 8; ++j) {
            c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
        }
        table[i] = c;
    }
    return table;
}

// ==================== X25519 (RFC 7748, TweetNaCl field arithmetic) ====================

using Fe = int64_t[16];

void fe_copy(Fe out, const Fe in) {
    for (int i = 0; i < 16; ++i) out[i] = in[i];
}

void fe_cswap(Fe p, Fe q, int64_t b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void fe_carry(Fe o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

void fe_from_bytes(Fe o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
}

void fe_to_bytes(uint8_t o[32], const Fe n) {
    Fe t, m;
    fe_copy(t, n);
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xff);
    }
}

void fe_add(Fe o, const Fe a, const Fe b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

void fe_sub(Fe o, const Fe a, const Fe b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

void fe_mul(Fe o, const Fe a, const Fe b) {
    int64_t t[31] = {};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    fe_carry(o);
    fe_carry(o);
}

void fe_sq(Fe o, const Fe a) {
    fe_mul(o, a, a);
}

void fe_inv(Fe o, const Fe i) {
    Fe c;
    fe_copy(c, i);
    for (int a = 253; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i);
    }
    fe_copy(o, c);
}

void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    std::memcpy(z, scalar, 32);
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    Fe x, a{}, b{}, c{}, d{}, e, f;
    fe_from_bytes(x, point);
    a[0] = 1;
    fe_copy(b, x);
    d[0] = 1;

    static constexpr Fe k121665 = {0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

    for (int i = 254; i >= 0; --i) {
        int64_t r = (z[i >> 3] >> (i & 7)) & 1;
        fe_cswap(a, b, r);
        fe_cswap(c, d, r);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_add(c, b, d);
        fe_sub(b, b, d);
        fe_sq(d, e);
        fe_sq(f, a);
        fe_mul(a, c, a);
        fe_mul(c, b, e);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_sq(b, a);
        fe_sub(c, d, f);
        fe_mul(a, c, k121665);
        fe_add(a, a, d);
        fe_mul(c, c, a);
        fe_mul(a, d, f);
        fe_mul(d, b, x);
        fe_sq(b, e);
        fe_cswap(a, b, r);
        fe_cswap(c, d, r);
    }
    fe_inv(c, c);
    fe_mul(a, a, c);
    fe_to_bytes(out, a);
}

// ==================== ChaCha20 (RFC 8439) ====================

inline void chacha_quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

void chacha20_block(const uint32_t state[16], uint8_t out[64]) {
    uint32_t x[16];
    std::memcpy(x, state, 64);
    for (int i = 0; i < 10; ++i) {
        chacha_quarter_round(x[0], x[4], x[8], x[12]);
        chacha_quarter_round(x[1], x[5], x[9], x[13]);
        chacha_quarter_round(x[2], x[6], x[10], x[14]);
        chacha_quarter_round(x[3], x[7], x[11], x[15]);
        chacha_quarter_round(x[0], x[5], x[10], x[15]);
        chacha_quarter_round(x[1], x[6], x[11], x[12]);
        chacha_quarter_round(x[2], x[7], x[8], x[13]);
        chacha_quarter_round(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; ++i) {
        store32_le(out + i * 4, x[i] + state[i]);
    }
}

void chacha20_init_state(uint32_t state[16], const Key32& key, const Nonce12& nonce, uint32_t counter) {
    state[0] = 0x61707865U;
    state[1] = 0x3320646eU;
    state[2] = 0x79622d32U;
    state[3] = 0x6b206574U;
    for (int i = 0; i < 8; ++i) {
        state[4 + i] = load32_le(key.data() + i * 4);
    }
    state[12] = counter;
    state[13] = load32_le(nonce.data());
    state[14] = load32_le(nonce.data() + 4);
    state[15] = load32_le(nonce.data() + 8);
}

void chacha20_xor(const Key32& key, const Nonce12& nonce, uint32_t counter,
                  const uint8_t* src, uint8_t* dst, size_t len) {
    uint32_t state[16];
    chacha20_init_state(state, key, nonce, counter);

    uint8_t keystream[64];
    size_t offset = 0;
    while (offset + 64 <= len) {
        chacha20_block(state, keystream);
        state[12]++;
        // XOR 8 bytes at a time for high throughput
        for (size_t i = 0; i < 64; i += 8) {
            uint64_t a, b;
            std::memcpy(&a, src + offset + i, 8);
            std::memcpy(&b, keystream + i, 8);
            a ^= b;
            std::memcpy(dst + offset + i, &a, 8);
        }
        offset += 64;
    }
    if (offset < len) {
        chacha20_block(state, keystream);
        for (size_t i = 0; offset + i < len; ++i) {
            dst[offset + i] = src[offset + i] ^ keystream[i];
        }
    }
}

// ==================== Poly1305 (RFC 8439, 64-bit / __uint128_t fast path) ====================

class Poly1305 {
public:
    explicit Poly1305(const uint8_t key[32]) {
        uint64_t t0 = load64_le(key);
        uint64_t t1 = load64_le(key + 8);
        // Clamp r per RFC 8439 Section 2.5
        r0_ = t0 & 0x0ffffffc0fffffffULL;
        r1_ = t1 & 0x0ffffffc0ffffffcULL;
        s0_ = load64_le(key + 16);
        s1_ = load64_le(key + 24);
    }

    void update(const uint8_t* data, size_t len) {
        size_t offset = 0;
        if (buf_len_ > 0) {
            size_t take = std::min(16 - buf_len_, len);
            std::memcpy(buf_ + buf_len_, data, take);
            buf_len_ += take;
            offset += take;
            if (buf_len_ == 16) {
                process_block(buf_, 16, false);
                buf_len_ = 0;
            }
        }
        while (offset + 16 <= len) {
            process_block(data + offset, 16, false);
            offset += 16;
        }
        if (offset < len) {
            buf_len_ = len - offset;
            std::memcpy(buf_, data + offset, buf_len_);
        }
    }

    void pad16() {
        if (buf_len_ > 0) {
            static constexpr uint8_t zeros[16] = {};
            update(zeros, 16 - buf_len_);
        }
    }

    Tag16 finalize() {
        if (buf_len_ > 0) {
            process_block(buf_, buf_len_, true);
            buf_len_ = 0;
        }
        // Final reduction mod 2^130 - 5
        uint64_t c = h2_ >> 2;
        h2_ &= 3;
        c = c * 5;
        __uint128_t sum = static_cast<__uint128_t>(h0_) + c;
        h0_ = static_cast<uint64_t>(sum);
        sum = static_cast<__uint128_t>(h1_) + static_cast<uint64_t>(sum >> 64);
        h1_ = static_cast<uint64_t>(sum);
        h2_ += static_cast<uint64_t>(sum >> 64);

        // Compute h - (2^130 - 5) = h + 5 - 2^130
        __uint128_t g = static_cast<__uint128_t>(h0_) + 5;
        uint64_t g0 = static_cast<uint64_t>(g);
        g = static_cast<__uint128_t>(h1_) + static_cast<uint64_t>(g >> 64);
        uint64_t g1 = static_cast<uint64_t>(g);
        uint64_t g2 = h2_ + static_cast<uint64_t>(g >> 64);

        // Select g if g2 >= 4 (i.e. h >= 2^130 - 5)
        uint64_t mask = (g2 >> 2) - 1ULL;  // 0 if g2>=4, ~0 if g2<4
        h0_ = (h0_ & mask) | (g0 & ~mask);
        h1_ = (h1_ & mask) | (g1 & ~mask);

        // h = (h + s) mod 2^128
        __uint128_t out = static_cast<__uint128_t>(h0_) + s0_;
        uint64_t f0 = static_cast<uint64_t>(out);
        out = static_cast<__uint128_t>(h1_) + s1_ + static_cast<uint64_t>(out >> 64);
        uint64_t f1 = static_cast<uint64_t>(out);

        Tag16 tag{};
        store64_le(tag.data(), f0);
        store64_le(tag.data() + 8, f1);
        return tag;
    }

private:
    void process_block(const uint8_t* block, size_t len, bool is_final) {
        uint8_t tmp[16] = {};
        if (is_final) {
            std::memcpy(tmp, block, len);
            tmp[len] = 1;
            block = tmp;
        }
        uint64_t b0 = load64_le(block);
        uint64_t b1 = load64_le(block + 8);
        uint64_t b2 = is_final ? 0ULL : 1ULL;

        // h += b
        __uint128_t s = static_cast<__uint128_t>(h0_) + b0;
        h0_ = static_cast<uint64_t>(s);
        s = static_cast<__uint128_t>(h1_) + b1 + static_cast<uint64_t>(s >> 64);
        h1_ = static_cast<uint64_t>(s);
        h2_ += b2 + static_cast<uint64_t>(s >> 64);

        // h *= r (mod 2^130 - 5), using 64-bit limbs + 128-bit products.
        // Since r1 is divisible by 4, 2^128 * r1 = 2^130 * (r1 >> 2) ≡ 5 * (r1 >> 2).
        uint64_t r1_54 = (r1_ >> 2) * 5;
        __uint128_t d0 = static_cast<__uint128_t>(h0_) * r0_ +
                         static_cast<__uint128_t>(h1_) * r1_54;
        __uint128_t d1 = static_cast<__uint128_t>(h0_) * r1_ +
                         static_cast<__uint128_t>(h1_) * r0_ +
                         static_cast<__uint128_t>(h2_) * r1_54;
        __uint128_t d2 = static_cast<__uint128_t>(h2_) * r0_;

        // Propagate carries
        d1 += static_cast<uint64_t>(d0 >> 64);
        d2 += static_cast<uint64_t>(d1 >> 64);

        uint64_t t0 = static_cast<uint64_t>(d0);
        uint64_t t1 = static_cast<uint64_t>(d1);
        __uint128_t c = d2 >> 2;
        uint64_t t2 = static_cast<uint64_t>(d2) & 3ULL;

        __uint128_t red = static_cast<__uint128_t>(t0) + c * 5;
        h0_ = static_cast<uint64_t>(red);
        red = static_cast<__uint128_t>(t1) + static_cast<uint64_t>(red >> 64);
        h1_ = static_cast<uint64_t>(red);
        h2_ = t2 + static_cast<uint64_t>(red >> 64);
    }

    uint64_t r0_ = 0, r1_ = 0;
    uint64_t s0_ = 0, s1_ = 0;
    uint64_t h0_ = 0, h1_ = 0, h2_ = 0;
    uint8_t buf_[16] = {};
    size_t buf_len_ = 0;
};

Tag16 compute_aead_tag(const Key32& key, const Nonce12& nonce,
                       const uint8_t* aad, size_t aad_len,
                       const uint8_t* ciphertext, size_t ct_len) {
    uint32_t state[16];
    chacha20_init_state(state, key, nonce, 0);
    uint8_t otk[64];
    chacha20_block(state, otk);

    Poly1305 poly(otk);
    if (aad_len > 0) {
        poly.update(aad, aad_len);
        poly.pad16();
    }
    if (ct_len > 0) {
        poly.update(ciphertext, ct_len);
        poly.pad16();
    }
    uint8_t lens[16];
    store64_le(lens, static_cast<uint64_t>(aad_len));
    store64_le(lens + 8, static_cast<uint64_t>(ct_len));
    poly.update(lens, 16);
    return poly.finalize();
}

}  // namespace

// ==================== SHA-256 ====================

Sha256::Sha256()
    : state_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19},
      bit_count_(0),
      buffer_{},
      buffer_len_(0),
      finalized_(false) {}

void Sha256::transform(const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               (static_cast<uint32_t>(block[i * 4 + 3]));
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256::update(const uint8_t* data, size_t len) {
    if (finalized_ || len == 0) return;

    bit_count_ += static_cast<uint64_t>(len) * 8ULL;
    size_t offset = 0;

    if (buffer_len_ > 0) {
        size_t to_copy = std::min(64 - buffer_len_, len);
        std::memcpy(buffer_ + buffer_len_, data, to_copy);
        buffer_len_ += to_copy;
        offset += to_copy;
        if (buffer_len_ == 64) {
            transform(buffer_);
            buffer_len_ = 0;
        }
    }

    while (offset + 64 <= len) {
        transform(data + offset);
        offset += 64;
    }

    if (offset < len) {
        buffer_len_ = len - offset;
        std::memcpy(buffer_, data + offset, buffer_len_);
    }
}

void Sha256::update(const char* data, size_t len) {
    update(reinterpret_cast<const uint8_t*>(data), len);
}

Sha256Digest Sha256::finalize() {
    if (!finalized_) {
        finalized_ = true;
        buffer_[buffer_len_++] = 0x80;
        if (buffer_len_ > 56) {
            std::memset(buffer_ + buffer_len_, 0, 64 - buffer_len_);
            transform(buffer_);
            buffer_len_ = 0;
        }
        std::memset(buffer_ + buffer_len_, 0, 56 - buffer_len_);
        for (int i = 0; i < 8; ++i) {
            buffer_[56 + i] = static_cast<uint8_t>((bit_count_ >> (56 - i * 8)) & 0xFF);
        }
        transform(buffer_);
    }

    Sha256Digest digest{};
    for (int i = 0; i < 8; ++i) {
        digest[i * 4] = static_cast<uint8_t>((state_[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xFF);
    }
    return digest;
}

Sha256Digest Sha256::hash_bytes(const uint8_t* data, size_t len) {
    Sha256 ctx;
    ctx.update(data, len);
    return ctx.finalize();
}

bool Sha256::hash_file(const std::filesystem::path& path, Sha256Digest& out_digest,
                       uint64_t max_bytes) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;

    Sha256 ctx;
    std::vector<char> buf(512 * 1024);
    uint64_t remaining = max_bytes;

    while (remaining > 0 && in) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(buf.size(), remaining));
        in.read(buf.data(), static_cast<std::streamsize>(to_read));
        std::streamsize got = in.gcount();
        if (got <= 0) break;
        ctx.update(buf.data(), static_cast<size_t>(got));
        remaining -= static_cast<uint64_t>(got);
    }
    if (in.bad()) return false;

    out_digest = ctx.finalize();
    return true;
}

std::string Sha256::to_hex(const Sha256Digest& digest) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : digest) {
        oss << std::setw(2) << static_cast<unsigned>(b);
    }
    return oss.str();
}

bool Sha256::from_hex(const std::string& hex, Sha256Digest& out_digest) {
    if (hex.size() != 64) return false;
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_val(hex[i * 2]);
        int lo = hex_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out_digest[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// ==================== CRC32 ====================

uint32_t crc32_compute(const uint8_t* data, size_t len) {
    static const auto table = make_crc32_table();
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc = table[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFU;
}

uint32_t crc32_compute(const char* data, size_t len) {
    return crc32_compute(reinterpret_cast<const uint8_t*>(data), len);
}

// ==================== Random & Constant-Time ====================

bool random_bytes(uint8_t* dst, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::getrandom(dst + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::ifstream ur("/dev/urandom", std::ios::binary);
            if (!ur) return false;
            ur.read(reinterpret_cast<char*>(dst + done), static_cast<std::streamsize>(len - done));
            return ur.gcount() == static_cast<std::streamsize>(len - done);
        }
        done += static_cast<size_t>(n);
    }
    return true;
}

bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

// ==================== HMAC-SHA256 & HKDF-SHA256 ====================

Sha256Digest hmac_sha256(const uint8_t* key, size_t key_len,
                         const uint8_t* data, size_t data_len) {
    uint8_t k_block[64] = {};
    if (key_len > 64) {
        auto hashed = Sha256::hash_bytes(key, key_len);
        std::memcpy(k_block, hashed.data(), 32);
    } else if (key_len > 0) {
        std::memcpy(k_block, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }

    Sha256 inner;
    inner.update(ipad, 64);
    if (data_len > 0) inner.update(data, data_len);
    auto inner_hash = inner.finalize();

    Sha256 outer;
    outer.update(opad, 64);
    outer.update(inner_hash.data(), 32);
    return outer.finalize();
}

void hkdf_sha256(const uint8_t* salt, size_t salt_len,
                 const uint8_t* ikm, size_t ikm_len,
                 const uint8_t* info, size_t info_len,
                 uint8_t* okm, size_t okm_len) {
    uint8_t zero_salt[32] = {};
    const uint8_t* actual_salt = (salt && salt_len > 0) ? salt : zero_salt;
    size_t actual_salt_len = (salt && salt_len > 0) ? salt_len : 32;

    Sha256Digest prk = hmac_sha256(actual_salt, actual_salt_len, ikm, ikm_len);

    Sha256Digest prev{};
    size_t prev_len = 0;
    size_t produced = 0;
    uint8_t counter = 1;

    std::vector<uint8_t> buf;
    while (produced < okm_len) {
        buf.clear();
        if (prev_len > 0) buf.insert(buf.end(), prev.begin(), prev.end());
        if (info && info_len > 0) buf.insert(buf.end(), info, info + info_len);
        buf.push_back(counter++);

        prev = hmac_sha256(prk.data(), prk.size(), buf.data(), buf.size());
        prev_len = prev.size();

        size_t take = std::min(okm_len - produced, prev_len);
        std::memcpy(okm + produced, prev.data(), take);
        produced += take;
    }
}

// ==================== X25519 Public API ====================

Key32 x25519_public_from_private(const Key32& priv) {
    static constexpr uint8_t kBasepoint[32] = {9};
    Key32 pub{};
    x25519_scalarmult(pub.data(), priv.data(), kBasepoint);
    return pub;
}

bool x25519_shared_secret(const Key32& priv, const Key32& peer_pub, Key32& out_shared) {
    x25519_scalarmult(out_shared.data(), priv.data(), peer_pub.data());
    uint8_t acc = 0;
    for (uint8_t b : out_shared) acc |= b;
    return acc != 0;
}

// ==================== ChaCha20-Poly1305 AEAD Public API ====================

void chacha20_poly1305_encrypt(const Key32& key, const Nonce12& nonce,
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* plaintext, size_t len,
                               uint8_t* ciphertext, Tag16& out_tag) {
    if (len > 0) {
        chacha20_xor(key, nonce, 1, plaintext, ciphertext, len);
    }
    out_tag = compute_aead_tag(key, nonce, aad, aad_len, ciphertext, len);
}

bool chacha20_poly1305_decrypt(const Key32& key, const Nonce12& nonce,
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* ciphertext, size_t len,
                               const Tag16& tag, uint8_t* plaintext) {
    Tag16 expected = compute_aead_tag(key, nonce, aad, aad_len, ciphertext, len);
    if (!constant_time_equal(expected.data(), tag.data(), 16)) {
        return false;
    }
    if (len > 0) {
        chacha20_xor(key, nonce, 1, ciphertext, plaintext, len);
    }
    return true;
}

Nonce12 make_counter_nonce(uint64_t counter) {
    Nonce12 n{};
    for (int i = 0; i < 8; ++i) {
        n[4 + i] = static_cast<uint8_t>((counter >> (56 - i * 8)) & 0xFF);
    }
    return n;
}

}  // namespace fileshare
