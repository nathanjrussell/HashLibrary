# HashLibrary
This is utilized by some other projects that need basic SHA Sum calculations.

## Contents
- `HashLibrary::sha256` - dependency-free SHA-256 C++ library (C++17)

## CMake integration (FetchContent)
In your consuming project:

```cmake
include(FetchContent)

FetchContent_Declare(
  HashLibrary
  GIT_REPOSITORY <your repo url>
  GIT_TAG        <tag-or-commit>
)
FetchContent_MakeAvailable(HashLibrary)

target_link_libraries(your_target PRIVATE HashLibrary::sha256)
```

Then include:

```cpp
#include <HashLibrary/sha256.hpp>
```

## Large files (chunked hashing)
Primary usage is to construct `Sha256` with a filename. The file is read in chunks (default 1 MiB), so it won’t be loaded fully into memory.

```cpp
#include <HashLibrary/sha256.hpp>

#include <string>

std::string sha256_file(const std::string& path) {
  HashLibrary::Sha256 sha(path); // reads file in chunks
  return sha.hexdigest();
}
```

You can also hash any `std::istream` (already-open file, memory stream, socket stream, etc.):

```cpp
#include <HashLibrary/sha256.hpp>

#include <istream>

std::string sha256_stream(std::istream& in) {
  HashLibrary::Sha256 sha;
  sha.update(in, 4 * 1024 * 1024); // 4 MiB chunks
  return sha.hexdigest();
}
```

## Build locally

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

## Quick example

```sh
./build/hashlibrary_sha256_example
# prints SHA-256("abc")
```
