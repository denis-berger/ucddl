# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger

# CMake package of ucddl: the C library as the target ucddl::ucddl, and ucddl_generate() and ucddl_check(). The same in the repository
# (a submodule for example) and in the Python package, whose `ucddl --cmake-dir` prints this folder:
#
#     execute_process(COMMAND ucddl --cmake-dir OUTPUT_VARIABLE UCDDL_DIR OUTPUT_STRIP_TRAILING_WHITESPACE)
#     find_package(ucddl CONFIG REQUIRED PATHS ${UCDDL_DIR} NO_DEFAULT_PATH)
#
#     ucddl_generate(proto.cddl proto.options abc proto-msg --names)
#     add_executable(app main.c proto-msg.c)
#     target_link_libraries(app ucddl::ucddl)
#
# add_subdirectory() of the repository, as before, also has ucddl::ucddl: both ways give the same target.

include_guard(GLOBAL)

if(NOT TARGET ucddl)
	add_subdirectory(${CMAKE_CURRENT_LIST_DIR} ${CMAKE_BINARY_DIR}/_ucddl)
endif()

include(${CMAKE_CURRENT_LIST_DIR}/tools/ucddl.cmake)
