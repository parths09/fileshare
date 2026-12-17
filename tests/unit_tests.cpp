#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "crypto.hpp"
#include "utils.hpp"

using namespace fileshare;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL (" << __FILE__ << ":" << __LINE__ << "): " #cond  \
                      << "\n";                                                   \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

namespace {

std::vector<uint8_t> from_hex_vec(const std::string& hex) {
    CHECK(hex.size() % 2 == 0);
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = hv(hex[i * 2]);
        int lo = hv(hex[i * 2 + 1]);
        CHECK(hi >= 0 && lo >= 0);
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

template <size_t N>
std::array<uint8_t, N> from_hex_arr(const std::string& hex) {
    auto v = from_hex_vec(hex);
    CHECK(v.size() == N);
    std::array<uint8_t, N> a{};
    std::memcpy(a.data(), v.data(), N);
    return a;
}

void test_sha256_vectors() {
    {
        auto d = Sha256::hash_bytes(reinterpret_cast<const uint8_t*>(""), 0);
        CHECK(Sha256::to_hex(d) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    {
        const char* s = "abc";
        auto d = Sha256::hash_bytes(reinterpret_cast<const uint8_t*>(s), 3);
        CHECK(Sha256::to_hex(d) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    {
        const char* s = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        Sha256 ctx;
        ctx.update(s, 10);
        ctx.update(s + 10, 20);
        ctx.update(s + 30, std::strlen(s) - 30);
        auto d = ctx.finalize();
        CHECK(Sha256::to_hex(d) ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

        Sha256Digest roundtrip{};
        CHECK(Sha256::from_hex(Sha256::to_hex(d), roundtrip));
        CHECK(roundtrip == d);
    }
}

void test_crc32_vectors() {
    const char* s = "123456789";
    CHECK(crc32_compute(s, 9) == 0xCBF43926U);
    CHECK(crc32_compute("", 0) == 0x00000000U);
}

void test_hkdf_rfc5869_vector1() {
    auto ikm = from_hex_vec("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    auto salt = from_hex_vec("000102030405060708090a0b0c");
    auto info = from_hex_vec("f0f1f2f3f4f5f6f7f8f9");
    auto expected = from_hex_vec(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865");

    std::vector<uint8_t> okm(42);
    hkdf_sha256(salt.data(), salt.size(), ikm.data(), ikm.size(),
                info.data(), info.size(), okm.data(), okm.size());
    CHECK(okm == expected);
}

void test_x25519_rfc7748_vector() {
    // RFC 7748 Section 6.1
    auto alice_priv = from_hex_arr<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    auto alice_pub_exp = from_hex_arr<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    auto bob_priv = from_hex_arr<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    auto bob_pub_exp = from_hex_arr<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    auto shared_exp = from_hex_arr<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    CHECK(x25519_public_from_private(alice_priv) == alice_pub_exp);
    CHECK(x25519_public_from_private(bob_priv) == bob_pub_exp);

    Key32 shared_a{}, shared_b{};
    CHECK(x25519_shared_secret(alice_priv, bob_pub_exp, shared_a));
    CHECK(x25519_shared_secret(bob_priv, alice_pub_exp, shared_b));
    CHECK(shared_a == shared_exp);
    CHECK(shared_b == shared_exp);

    // Reject all-zero low-order public key
    Key32 zero_pub{};
    Key32 bad_shared{};
    CHECK(!x25519_shared_secret(alice_priv, zero_pub, bad_shared));
}

void test_chacha20_poly1305_rfc8439_vector() {
    // RFC 8439 Section 2.8.2
    auto key = from_hex_arr<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    auto nonce = from_hex_arr<12>("070000004041424344454647");
    auto aad = from_hex_vec("50515253c0c1c2c3c4c5c6c7");
    const std::string pt_str =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    auto expected_ct = from_hex_vec(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116");
    auto expected_tag = from_hex_arr<16>("1ae10b594f09e26a7e902ecbd0600691");

    std::vector<uint8_t> ct(pt_str.size());
    Tag16 tag{};
    chacha20_poly1305_encrypt(key, nonce, aad.data(), aad.size(),
                              reinterpret_cast<const uint8_t*>(pt_str.data()), pt_str.size(),
                              ct.data(), tag);
    CHECK(ct == expected_ct);
    CHECK(tag == expected_tag);

    // Decrypt in-place
    std::vector<uint8_t> pt = ct;
    CHECK(chacha20_poly1305_decrypt(key, nonce, aad.data(), aad.size(),
                                    pt.data(), pt.size(), tag, pt.data()));
    CHECK(std::string(pt.begin(), pt.end()) == pt_str);

    // Tampered ciphertext must fail authentication
    ct[10] ^= 0x01;
    std::vector<uint8_t> bad_pt(ct.size());
    CHECK(!chacha20_poly1305_decrypt(key, nonce, aad.data(), aad.size(),
                                     ct.data(), ct.size(), tag, bad_pt.data()));
}

void test_endian_roundtrip() {
    uint8_t buf[8] = {};
    write_u16_be(buf, 0x1234);
    CHECK(read_u16_be(buf) == 0x1234);

    write_u32_be(buf, 0x12345678U);
    CHECK(read_u32_be(buf) == 0x12345678U);

    write_u64_be(buf, 0x0123456789ABCDEFULL);
    CHECK(read_u64_be(buf) == 0x0123456789ABCDEFULL);
}

void test_sanitize_filename() {
    CHECK(sanitize_filename("report.pdf").value() == "report.pdf");
    CHECK(sanitize_filename("my file (1).tar.gz").value() == "my file (1).tar.gz");
    CHECK(!sanitize_filename("").has_value());
    CHECK(!sanitize_filename(".").has_value());
    CHECK(!sanitize_filename("..").has_value());
    CHECK(!sanitize_filename("../secret").has_value());
    CHECK(!sanitize_filename("dir/file").has_value());
    CHECK(!sanitize_filename("dir\\file").has_value());
    CHECK(!sanitize_filename("/etc/passwd").has_value());
    CHECK(!sanitize_filename(std::string(300, 'a')).has_value());
}

void test_strip_quotes_and_format() {
    CHECK(strip_quotes("") == "");
    CHECK(strip_quotes("'hello world'") == "hello world");
    CHECK(strip_quotes("\"foo/bar\"") == "foo/bar");
    CHECK(format_bytes(0) == "0 B");
    CHECK(format_bytes(1024) == "1.00 KiB");
    CHECK(format_bytes(1024ULL * 1024ULL) == "1.00 MiB");
    CHECK(format_bytes(1ULL << 30) == "1.00 GiB");
}

}  // namespace

int main() {
    test_sha256_vectors();
    test_crc32_vectors();
    test_hkdf_rfc5869_vector1();
    test_x25519_rfc7748_vector();
    test_chacha20_poly1305_rfc8439_vector();
    test_endian_roundtrip();
    test_sanitize_filename();
    test_strip_quotes_and_format();
    std::cout << "All unit & RFC crypto test vectors passed.\n";
    return 0;
}
