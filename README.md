# HashLibrary
This is utilized by some other projects that need basic SHA Sum calculations.

## Contents
- `HashLibrary::sha256`  dependency-free SHA-256 C++ library (C++17)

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
