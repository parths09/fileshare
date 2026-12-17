#pragma once

#include <cstdint>

namespace fileshare {

constexpr char kProtocolMagic[4] = {'F', 'S', 'H', '3'};
constexpr uint8_t kProtocolVersion = 3;

constexpr uint8_t kFlagEncrypted = 0x01;

constexpr uint16_t kDefaultTcpPort = 12345;
constexpr uint16_t kDefaultUdpPort = 41234;
constexpr const char* kIpv4MulticastGroup = "239.255.70.83";
constexpr const char* kIpv6MulticastGroup = "ff02::4653";

constexpr uint16_t kMaxFilenameLen = 255;
constexpr uint32_t kMinChunkSize = 4 * 1024;            // 4 KiB
constexpr uint32_t kDefaultChunkSize = 512 * 1024;      // 512 KiB
constexpr uint32_t kMaxChunkSize = 16 * 1024 * 1024;    // 16 MiB
constexpr int kDefaultTimeoutSec = 30;
constexpr int kDefaultAcceptWaitSec = 300;

enum class MsgType : uint8_t {
    HelloMeta = 1,
    MetaResponse = 2,
    Chunk = 3,
    Fin = 4,
    VerifyResult = 5,
};

enum class MetaStatus : uint8_t {
    Accept = 0,
    Reject = 1,
    AlreadyComplete = 2,
    ProtocolError = 3,
};

enum class VerifyStatus : uint8_t {
    Ok = 0,
    SizeMismatch = 1,
    HashMismatch = 2,
    ChunkCrcError = 3,
    IoError = 4,
    ProtocolError = 5,
    Cancelled = 6,
    AuthError = 7,
};

// KeyHello (plaintext 1-RTT handshake before AEAD encrypted framing):
// magic(4)="FSH3" + version(1)=3 + flags(1) + x25519_pub(32) = 38 bytes
constexpr size_t kKeyHelloSize = 38;

// Encrypted/framed record envelope:
// frame_len(4 BE, also AEAD AAD) + payload(frame_len) [+ poly1305_tag(16) when encrypted]
constexpr size_t kFrameLenSize = 4;
constexpr size_t kAeadTagSize = 16;

// Inner message sizes (all encrypted inside AEAD frames when kFlagEncrypted is set):
// HelloMeta header: type(1) + file_size(8) + chunk_size(4) + sha256(32) + fn_len(2) = 47 bytes (+ filename)
constexpr size_t kHelloMetaHeaderSize = 47;
// MetaResponse: type(1) + status(1) + resume_offset(8) = 10 bytes
constexpr size_t kMetaResponseSize = 10;
// Chunk/Fin header: type(1) + chunk_index(8) + data_len(4) + crc32(4) = 17 bytes (+ payload)
constexpr size_t kChunkHeaderSize = 17;
// VerifyResult: type(1) + status(1) + sha256(32) = 34 bytes
constexpr size_t kVerifyResultSize = 34;

// Discovery beacon & probe packets (UDP):
// Beacon: magic(4)="FSHB" + version(1)=3 + flags(1) + tcp_port(2 BE) + hostname_len(1) + hostname(<=63)
// Probe:  magic(4)="FSHP" + version(1)=3 + reserved(3) = 8 bytes
constexpr char kBeaconMagic[4] = {'F', 'S', 'H', 'B'};
constexpr char kProbeMagic[4] = {'F', 'S', 'H', 'P'};
constexpr size_t kBeaconPacketSize = 72;
constexpr size_t kProbePacketSize = 8;

}  // namespace fileshare
