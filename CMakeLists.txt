cmake_minimum_required(VERSION 3.10)
project(keyden C)

set(CMAKE_C_COMPILER clang)
set(CMAKE_C_STANDARD 11)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_FLAGS "-O3 -fsanitize=address -g -Wall -Wextra")

add_definitions(-DSRC_DIR="${CMAKE_SOURCE_DIR}/")

include_directories(
  ${CMAKE_SOURCE_DIR}/include/
)

find_package(OpenSSL REQUIRED)

add_executable(server server.c)
target_link_libraries(server OpenSSL::SSL OpenSSL::Crypto)

add_executable(client client.c)
target_link_libraries(client OpenSSL::SSL OpenSSL::Crypto)
