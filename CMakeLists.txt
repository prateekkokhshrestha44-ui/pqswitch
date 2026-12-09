cmake_minimum_required(VERSION 3.16)
project(pqswitch VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# OpenSSL 3.5 or later provides ML-KEM, ML-DSA, SLH-DSA and X25519MLKEM768.
# PQS_ALLOW_OLD_OPENSSL lets the code compile against older headers; every call
# then reports PQS_ERR_UNSUPPORTED at run time and the tests are skipped.
option(PQS_ALLOW_OLD_OPENSSL "Build against OpenSSL older than 3.5 (compile check only)" OFF)
if(PQS_ALLOW_OLD_OPENSSL)
  find_package(OpenSSL 3.0 REQUIRED)
else()
  find_package(OpenSSL 3.5 REQUIRED)
endif()

add_library(pqswitch src/pqswitch.c)
target_include_directories(pqswitch PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)
target_link_libraries(pqswitch PUBLIC OpenSSL::Crypto)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(pqswitch PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
if(BUILD_TESTING)
  add_executable(test_pqswitch tests/test_pqswitch.c)
  target_link_libraries(test_pqswitch PRIVATE pqswitch)
  add_test(NAME pqswitch COMMAND test_pqswitch)
  set_tests_properties(pqswitch PROPERTIES SKIP_RETURN_CODE 77)
endif()

install(TARGETS pqswitch)
install(FILES include/pqswitch.h DESTINATION include)

# Licence checks: the vendor's ML-DSA-65 public key is built into the command.
# Without the key file the command is built with no licence check.
set(PQS_LICENSE_PUBKEY "${CMAKE_CURRENT_SOURCE_DIR}/license/vendor-pub.pem"
    CACHE FILEPATH "Vendor public key that signs pq-switch licences")
set(PQS_VENDOR_PUBKEY_C "")
if(EXISTS "${PQS_LICENSE_PUBKEY}")
  file(READ "${PQS_LICENSE_PUBKEY}" _pqs_vendor_pem)
  string(REPLACE "\n" "\\n" PQS_VENDOR_PUBKEY_C "${_pqs_vendor_pem}")
  message(STATUS "pqswitch: licence checks on (${PQS_LICENSE_PUBKEY})")
else()
  message(STATUS "pqswitch: no ${PQS_LICENSE_PUBKEY}, licence checks off")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${PQS_LICENSE_PUBKEY}")
configure_file(src/vendor_key.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/vendor_key.h)

add_executable(pqswitch-cli src/pqswitch_cli.c src/license.c)
set_target_properties(pqswitch-cli PROPERTIES OUTPUT_NAME pqswitch)
target_include_directories(pqswitch-cli PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(pqswitch-cli PRIVATE pqswitch)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(pqswitch-cli PRIVATE -Wall -Wextra -Wpedantic)
endif()
install(TARGETS pqswitch-cli)

if(BUILD_TESTING)
  # Same command, but it takes the vendor key only from $PQSWITCH_VENDOR_PUBKEY_FILE:
  # the licence test issues licences with a throwaway key, and the CLI and TLS
  # tests run with licence checks off. Never installed.
  add_executable(pqswitch-licensetest src/pqswitch_cli.c src/license.c)
  target_include_directories(pqswitch-licensetest PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)
  target_compile_definitions(pqswitch-licensetest PRIVATE PQS_LICENSE_TESTING)
  target_link_libraries(pqswitch-licensetest PRIVATE pqswitch)
  add_test(NAME license
    COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/license_test.sh
            $<TARGET_FILE:pqswitch-licensetest> ${CMAKE_CURRENT_SOURCE_DIR}/scripts/license-vendor.sh)
  set_tests_properties(license PROPERTIES SKIP_RETURN_CODE 77)
endif()

if(BUILD_TESTING)
  add_test(NAME pqswitch-cli
    COMMAND ${CMAKE_COMMAND} -E env sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_test.sh
            $<TARGET_FILE:pqswitch-licensetest> ${OPENSSL_INCLUDE_DIR}/../bin/openssl)
  set_tests_properties(pqswitch-cli PROPERTIES SKIP_RETURN_CODE 77)
endif()

if(BUILD_TESTING)
  add_test(NAME tls-e2e
    COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/tls_e2e.sh
            $<TARGET_FILE:pqswitch-licensetest> ${OPENSSL_INCLUDE_DIR}/../bin/openssl)
  set_tests_properties(tls-e2e PROPERTIES SKIP_RETURN_CODE 77)
endif()
