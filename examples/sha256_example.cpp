#include <HashLibrary/sha256.hpp>

#include <iostream>
#include <sstream>

int main() {
  std::istringstream in("abc");

  HashLibrary::Sha256 sha;
  sha.update(in);

  std::cout << sha.hexdigest() << "\n";
  return 0;
}
