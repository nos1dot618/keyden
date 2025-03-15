cmake_minimum_required(VERSION 3.10)
project(keyden C)

set(CMAKE_C_COMPILER clang)
set(CMAKE_C_STANDARD 11)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_compile_options(-Wall -Wextra)

include_directories(
  ${CMAKE_SOURCE_DIR}/include/
)

find_package(OpenSSL REQUIRED)

add_executable(server server.c)
add_definitions(-DSRC_DIR=\"${CMAKE_SOURCE_DIR}/\")
target_link_libraries(server OpenSSL::SSL OpenSSL::Crypto)

add_executable(client client.c)
