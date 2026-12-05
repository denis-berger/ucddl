cmake_minimum_required(VERSION 3.20)

project(ucddl-tests C)

enable_testing()

set(CMAKE_C_STANDARD 11)
add_compile_options(-Wall -Wextra -Wno-unused-parameter -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all)
add_link_options(-fsanitize=address,undefined)

set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../src)

# ------------------------------------------------------------------------------

add_executable(test-cbor test-cbor.c ${CORE}/ucbor-enc.c ${CORE}/ucbor-dec.c ${CORE}/ucbor-indef.c)
target_include_directories(test-cbor PRIVATE ${CORE})
add_test(NAME cbor COMMAND test-cbor)

# ------------------------------------------------------------------------------
# Also used by test_ucddl.py

include(${CORE}/../tools/ucddl.cmake)
ucddl_check(${CMAKE_CURRENT_SOURCE_DIR}/msg.cddl ${CMAKE_CURRENT_SOURCE_DIR}/msg.options
	${CMAKE_CURRENT_SOURCE_DIR}/test-msg-gen.h)

file(GLOB CORE_SRCS ${CORE}/*.c)
add_executable(test-msg test-msg.c test-msg-gen.c ${CORE_SRCS})
target_include_directories(test-msg PRIVATE ${CORE})
add_test(NAME msg COMMAND test-msg)
