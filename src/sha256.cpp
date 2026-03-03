#include <HashLibrary/sha256.hpp>

#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <istream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace HashLibrary {

namespace {

constexpr std::array<std::uint32_t, 64> K = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U,
    0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U,
    0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU,
    0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

inline std::uint32_t rotr(std::uint32_t x, std::uint32_t n) {
  return (x >> n) | (x << (32U - n));
}

inline std::uint32_t ch(std::uint32_t x, std::uint32_t y, std::uint32_t z) {
  return (x & y) ^ (~x & z);
}

inline std::uint32_t maj(std::uint32_t x, std::uint32_t y, std::uint32_t z) {
  return (x & y) ^ (x & z) ^ (y & z);
}

inline std::uint32_t bigSigma0(std::uint32_t x) {
  return rotr(x, 2U) ^ rotr(x, 13U) ^ rotr(x, 22U);
}

inline std::uint32_t bigSigma1(std::uint32_t x) {
  return rotr(x, 6U) ^ rotr(x, 11U) ^ rotr(x, 25U);
}

inline std::uint32_t smallSigma0(std::uint32_t x) {
  return rotr(x, 7U) ^ rotr(x, 18U) ^ (x >> 3U);
}

inline std::uint32_t smallSigma1(std::uint32_t x) {
  return rotr(x, 17U) ^ rotr(x, 19U) ^ (x >> 10U);
}

inline std::uint32_t readBe32(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | (static_cast<std::uint32_t>(p[3]));
}

} // namespace

Sha256::Sha256() {
  reset();
}

Sha256::Sha256(std::istream& in, std::size_t chunkSize) {
  reset();
  update(in, chunkSize);
}

Sha256::Sha256(const std::string& filename, std::size_t chunkSize) {
  reset();

  std::ifstream in(filename, std::ios::binary);
  if (!in) {
    throw std::runtime_error("Sha256: failed to open file: " + filename);
  }

  update(in, chunkSize);
}

void Sha256::reset() {
  totalLen_ = 0;
  bufferLen_ = 0;
  state_ = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
}

void Sha256::update(const void* data, std::size_t len) {
  update(static_cast<const std::uint8_t*>(data), len);
}

void Sha256::update(const std::string& s) {
  update(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
}

void Sha256::update(const std::uint8_t* data, std::size_t len) {
  if (len == 0) return;
  if (!data) throw std::invalid_argument("Sha256::update: data is null with non-zero len");

  // totalLen_ is bytes, later converted to bits.
  if (totalLen_ > (std::numeric_limits<std::uint64_t>::max() - static_cast<std::uint64_t>(len))) {
    throw std::overflow_error("Sha256::update: message too long");
  }
  totalLen_ += static_cast<std::uint64_t>(len);

  std::size_t idx = 0;
  if (bufferLen_ > 0) {
    const std::size_t need = 64 - bufferLen_;
    const std::size_t take = std::min(need, len);
    std::copy(data, data + take, buffer_.begin() + static_cast<std::ptrdiff_t>(bufferLen_));
    bufferLen_ += take;
    idx += take;
    if (bufferLen_ == 64) {
      transform(buffer_.data());
      bufferLen_ = 0;
    }
  }

  while (idx + 64 <= len) {
    transform(data + idx);
    idx += 64;
  }

  const std::size_t rem = len - idx;
  if (rem > 0) {
    std::copy(data + idx, data + len, buffer_.begin());
    bufferLen_ = rem;
  }
}

void Sha256::update(std::istream& in, std::size_t chunkSize) {
  if (chunkSize == 0) {
    throw std::invalid_argument("Sha256::update(stream): chunkSize must be > 0");
  }

  std::vector<std::uint8_t> buf(chunkSize);

  while (true) {
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    const std::streamsize got = in.gcount();

    if (got > 0) {
      update(buf.data(), static_cast<std::size_t>(got));
    }

    if (!in) {
      if (in.eof()) {
        break;
      }
      throw std::runtime_error("Sha256::update(stream): error while reading stream");
    }
  }
}

std::array<std::uint8_t, 32> Sha256::digest() {
  // Padding: 0x80 then zeros, then 64-bit big-endian length in bits.
  std::array<std::uint8_t, 64> pad{};
  pad[0] = 0x80;

  const std::uint64_t totalBits = totalLen_ * 8ULL;

  const std::size_t padLen = (bufferLen_ < 56) ? (56 - bufferLen_) : (56 + 64 - bufferLen_);
  update(pad.data(), padLen);

  std::array<std::uint8_t, 8> lenBytes{};
  for (int i = 0; i < 8; ++i) {
    lenBytes[static_cast<std::size_t>(7 - i)] = static_cast<std::uint8_t>((totalBits >> (i * 8)) & 0xFFULL);
  }
  update(lenBytes.data(), lenBytes.size());

  std::array<std::uint8_t, 32> out{};
  for (int i = 0; i < 8; ++i) {
    const std::uint32_t w = state_[static_cast<std::size_t>(i)];
    out[static_cast<std::size_t>(i * 4 + 0)] = static_cast<std::uint8_t>((w >> 24) & 0xFFU);
    out[static_cast<std::size_t>(i * 4 + 1)] = static_cast<std::uint8_t>((w >> 16) & 0xFFU);
    out[static_cast<std::size_t>(i * 4 + 2)] = static_cast<std::uint8_t>((w >> 8) & 0xFFU);
    out[static_cast<std::size_t>(i * 4 + 3)] = static_cast<std::uint8_t>((w >> 0) & 0xFFU);
  }
  return out;
}

std::string Sha256::hexdigest() {
  const auto d = digest();
  std::ostringstream ss;
  ss << std::hex << std::setfill('0');
  for (std::uint8_t b : d) {
    ss << std::setw(2) << static_cast<int>(b);
  }
  return ss.str();
}

std::array<std::uint8_t, 32> Sha256::sum(const std::uint8_t* data, std::size_t len) {
  Sha256 sha;
  sha.update(data, len);
  return sha.digest();
}

std::string Sha256::sumHex(const std::uint8_t* data, std::size_t len) {
  Sha256 sha;
  sha.update(data, len);
  return sha.hexdigest();
}

std::string Sha256::streamHex(std::istream& in, std::size_t chunkSize) {
  Sha256 sha;
  sha.update(in, chunkSize);
  return sha.hexdigest();
}

void Sha256::transform(const std::uint8_t* block) {
  std::array<std::uint32_t, 64> w{};
  for (int i = 0; i < 16; ++i) {
    w[static_cast<std::size_t>(i)] = readBe32(block + i * 4);
  }
  for (int i = 16; i < 64; ++i) {
    w[static_cast<std::size_t>(i)] =
        smallSigma1(w[static_cast<std::size_t>(i - 2)]) + w[static_cast<std::size_t>(i - 7)] +
        smallSigma0(w[static_cast<std::size_t>(i - 15)]) + w[static_cast<std::size_t>(i - 16)];
  }

  std::uint32_t a = state_[0];
  std::uint32_t b = state_[1];
  std::uint32_t c = state_[2];
  std::uint32_t d = state_[3];
  std::uint32_t e = state_[4];
  std::uint32_t f = state_[5];
  std::uint32_t g = state_[6];
  std::uint32_t h = state_[7];

  for (int i = 0; i < 64; ++i) {
    const std::uint32_t t1 = h + bigSigma1(e) + ch(e, f, g) + K[static_cast<std::size_t>(i)] +
                             w[static_cast<std::size_t>(i)];
    const std::uint32_t t2 = bigSigma0(a) + maj(a, b, c);
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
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

} // namespace HashLibrary
