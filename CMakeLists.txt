cmake_minimum_required(VERSION 3.20)

project(HashLibrary VERSION 0.1.0 LANGUAGES CXX)

option(HASHLIBRARY_BUILD_TESTS "Build HashLibrary tests" ON)
option(HASHLIBRARY_BUILD_EXAMPLES "Build HashLibrary examples" ON)

add_library(HashLibrary_sha256)
add_library(HashLibrary::sha256 ALIAS HashLibrary_sha256)

target_sources(HashLibrary_sha256
  PRIVATE
    src/sha256.cpp
)

target_include_directories(HashLibrary_sha256
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

# SHA-256 is standalone; no external deps.
target_compile_features(HashLibrary_sha256 PUBLIC cxx_std_17)

target_compile_options(HashLibrary_sha256 PRIVATE
  $<$<CXX_COMPILER_ID:MSVC>:/W4>
  $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra -Wpedantic>
)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS HashLibrary_sha256
  EXPORT HashLibraryTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT HashLibraryTargets
  NAMESPACE HashLibrary::
  FILE HashLibraryTargets.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/HashLibrary
)

write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/HashLibraryConfigVersion.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion
)

configure_package_config_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/HashLibraryConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/HashLibraryConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/HashLibrary
)

install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/HashLibraryConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/HashLibraryConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/HashLibrary
)

if (HASHLIBRARY_BUILD_EXAMPLES)
  add_executable(hashlibrary_sha256_example examples/sha256_example.cpp)
  target_link_libraries(hashlibrary_sha256_example PRIVATE HashLibrary::sha256)
endif()

if (HASHLIBRARY_BUILD_TESTS)
  enable_testing()
  add_executable(hashlibrary_sha256_tests tests/sha256_tests.cpp)
  target_link_libraries(hashlibrary_sha256_tests PRIVATE HashLibrary::sha256)
  add_test(NAME hashlibrary_sha256_tests COMMAND hashlibrary_sha256_tests)
endif()

