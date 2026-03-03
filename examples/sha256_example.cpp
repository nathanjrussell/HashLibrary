#include <HashLibrary/sha256.hpp>

#include <iostream>

int main() {
  const std::string msg = "abc";
  HashLibrary::Sha256 sha;
  sha.update(msg);

  std::cout << sha.hexdigest() << "\n";
  return 0;
}

