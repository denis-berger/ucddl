# SPDX-License-Identifier: Zlib
# Copyright (c) 2026 Denis Berger

# Stops the build if the CDDL, the options or the FORMAT of ucddl.py changed and the C files were not generated again.
#
#     include(ucddl/tools/ucddl.cmake)
#     ucddl_check(proto.cddl proto.options proto-msg.h)		# - for no options file

function(ucddl_check CDDL OPTIONS HEADER)
	set(TOOL ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/ucddl.py)

	# A change of one of them runs cmake again at the next build
	set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CDDL} ${HEADER} ${TOOL})

	# Comments and spaces do not count, annotations and strings do: same as digest() in ucddl.py
	file(READ ${CDDL} TEXT)
	string(REGEX REPLACE "(\"(\\\\.|[^\"\\])*\"|'(\\\\.|[^'\\])*'|[^;\"' \t\r\n]+|[\"'])(;([^@;\n][^;\n]*)?|[ \t\r\n]+)*" "\\1 " TEXT ".${TEXT}")

	set(OPTS "")
	if(NOT OPTIONS STREQUAL "-")
		set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${OPTIONS})
		file(READ ${OPTIONS} OPTS)
	endif()
	string(REGEX REPLACE "#[^\n]*" "" OPTS "${OPTS}")
	string(REGEX REPLACE "[ \t\r\n]+" " " OPTS "${OPTS}")

	# FORMAT of ucddl.py, not its text
	file(STRINGS ${TOOL} FORMAT REGEX "^FORMAT = [0-9]+$")
	string(REGEX REPLACE "^FORMAT = " "" FORMAT "${FORMAT}")
	string(SHA256 SHA "${TEXT}${OPTS}format ${FORMAT}")

	file(READ ${HEADER} TEXT)
	string(FIND "${TEXT}" "// sha256 ${SHA}" AT)

	if(AT EQUAL -1)
		message(FATAL_ERROR "${CDDL}, ${OPTIONS} or the FORMAT of ucddl.py changed: run ucddl.py to update ${HEADER}")
	endif()
endfunction()

# Generates the C files when the CDDL, the options or the compiler changed, if Python 3.10 or later is there. Otherwise only ucddl_check():
# the files must then be in the sources. They are written next to the CDDL, so that they can be kept in git: the output is the same for the
# same input. Other arguments go to ucddl.py, for example --names.
#
#     ucddl_generate(proto.cddl proto.options abc proto-msg --names)		# proto-msg.c and .h, prefix abc_
#     ucddl_generate(proto.cddl proto.options abc proto-direct --direct)	# code that calls ucbor, without tables
#     add_executable(app main.c proto-msg.c)
function(ucddl_generate CDDL OPTIONS PREFIX OUT)
	set(TOOL ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/ucddl.py)
	cmake_path(ABSOLUTE_PATH CDDL)
	cmake_path(ABSOLUTE_PATH OUT)
	set(DEPS ${CDDL} ${TOOL})
	if(NOT OPTIONS STREQUAL "-")
		cmake_path(ABSOLUTE_PATH OPTIONS)
		list(APPEND DEPS ${OPTIONS})
	endif()

	find_package(Python3 3.10 COMPONENTS Interpreter QUIET)
	if(NOT Python3_Interpreter_FOUND)
		ucddl_check(${CDDL} ${OPTIONS} ${OUT}.h)
		return()
	endif()

	file(GLOB PARSER ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/cddlparser/*.py)
	add_custom_command(OUTPUT ${OUT}.c ${OUT}.h
		COMMAND Python3::Interpreter ${TOOL} ${CDDL} ${OPTIONS} ${PREFIX} -o ${OUT} ${ARGN}
		DEPENDS ${DEPS} ${PARSER}
		COMMENT "ucddl.py ${CDDL}"
		VERBATIM)
endfunction()
