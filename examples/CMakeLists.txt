# Examples on the computer that builds them:
#
#     cmake -B build examples && cmake --build build && build/hello/hello
#
# m0plus-size is built on its own, for Cortex-M0+: see its CMakeLists.txt.

cmake_minimum_required(VERSION 3.20)

project(ucddl-examples C)

set(CMAKE_C_STANDARD 11)
add_compile_options(-Wall -Wextra -Wno-unused-parameter -Werror)

add_subdirectory(.. ucddl)
include(../tools/ucddl.cmake)

add_subdirectory(hello)
add_subdirectory(keys)
add_subdirectory(config)
add_subdirectory(cose)
add_subdirectory(senml)
add_subdirectory(edhoc)
add_subdirectory(tree)
add_subdirectory(stream)
add_subdirectory(secure)
