cmake_minimum_required(VERSION 3.20)

project(ucddl C)

file(GLOB SRCS src/*.c src/*.h)

add_library(ucddl STATIC EXCLUDE_FROM_ALL ${SRCS})
add_library(ucddl::ucddl ALIAS ucddl)		# the name of the CMake package, ucddl-config.cmake

target_include_directories(ucddl PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

# Handlers share one signature, most of them do not use all of it
target_compile_options(ucddl PRIVATE -Wno-unused-parameter)
