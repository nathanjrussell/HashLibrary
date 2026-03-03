#include <HashLibrary/sha256.hpp>

#include <cassert>
#include <cstdint>
#include <string>
#include <vector>

static void test_known_vectors() {
  {
    HashLibrary::Sha256 sha;
    sha.update(std::string(""));
    assert(sha.hexdigest() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  }
  {
    HashLibrary::Sha256 sha;
    sha.update(std::string("abc"));
    assert(sha.hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  }
  {
    // 1,000,000 'a'
    std::vector<std::uint8_t> data(1000000, static_cast<std::uint8_t>('a'));
    HashLibrary::Sha256 sha;
    sha.update(data.data(), data.size());
    assert(sha.hexdigest() == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  }
}

static void test_split_updates() {
  HashLibrary::Sha256 sha;
  const std::string s = "The quick brown fox jumps over the lazy dog";

  // Update one byte at a time.
  for (char c : s) {
    sha.update(reinterpret_cast<const std::uint8_t*>(&c), 1);
  }

  assert(sha.hexdigest() == "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592");
}

int main() {
  test_known_vectors();
  test_split_updates();
  return 0;
}
