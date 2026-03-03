#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace HashLibrary {

// Minimal, dependency-free SHA-256 implementation.
//
// Contract:
// - Call update() any number of times with bytes.
// - Call digest() or hexdigest() once to finalize and get the hash.
// - After digest/hexdigest, the object is still valid but represents the finalized state;
//   call reset() to reuse.
class Sha256 {
public:
  Sha256();

  void reset();

  void update(const std::uint8_t* data, std::size_t len);
  void update(const void* data, std::size_t len);
  void update(const std::string& s);

  std::array<std::uint8_t, 32> digest();
  std::string hexdigest();

  // Convenience helpers.
  static std::array<std::uint8_t, 32> sum(const std::uint8_t* data, std::size_t len);
  static std::string sumHex(const std::uint8_t* data, std::size_t len);
  static std::string fileHex(const std::string& path);

private:
  void transform(const std::uint8_t* block);

  std::uint64_t totalLen_ = 0;
  std::size_t bufferLen_ = 0;
  std::array<std::uint8_t, 64> buffer_{};
  std::array<std::uint32_t, 8> state_{};
};

} // namespace HashLibrary

