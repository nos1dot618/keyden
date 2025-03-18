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

add_executable(kdc kdc.c)
target_link_libraries(kdc OpenSSL::SSL OpenSSL::Crypto)

add_executable(prnsrv prnsrv.c)
target_link_libraries(prnsrv OpenSSL::SSL OpenSSL::Crypto)

add_executable(client client.c)
target_link_libraries(client OpenSSL::SSL OpenSSL::Crypto)

enable_testing()

add_executable(test_hex_bin_convertion tests/test_hex_bin_convertion.c)
target_link_libraries(test_hex_bin_convertion OpenSSL::SSL OpenSSL::Crypto)
add_test(NAME test_hex_bin_convertion COMMAND test_hex_bin_convertion)

add_executable(test_enc_dec tests/test_enc_dec.c)
target_link_libraries(test_enc_dec OpenSSL::SSL OpenSSL::Crypto)
add_test(NAME test_enc_dec COMMAND test_enc_dec)

add_executable(test_sim tests/test_sim.c)
target_link_libraries(test_sim OpenSSL::SSL OpenSSL::Crypto)
add_test(NAME test_sim COMMAND test_sim)
