# What ucddl adds to the flash of a Cortex-M0+, with the options that only link what the CDDL uses:
#
#     cmake -B build-m0 -DCMAKE_TOOLCHAIN_FILE=arm-none-eabi.cmake examples/m0plus-size
#     cmake --build build-m0
#
# Builds it twice, with tables (firmware) and with code that calls ucbor (firmware-direct, ucddl.py --direct). Prints the size of each one,
# then each function and table that is linked, with its size in bytes. Change device.cddl to see
# what a feature costs: a float, a text, a list, a choice...
#
# firmware-array, -array-direct: a history whose commands are in a C array. firmware-stream, -stream-direct: read item by item (stream).

cmake_minimum_required(VERSION 3.20)

project(ucddl-m0plus-size C)

set(CMAKE_C_STANDARD 11)
add_compile_options(-mcpu=cortex-m0plus -mthumb -Os -ffunction-sections -fdata-sections -Wall -Wextra -Wno-unused-parameter
					-Werror)
add_link_options(-mcpu=cortex-m0plus -mthumb -nostartfiles --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections -Wl,-e,reset)

add_subdirectory(../.. ucddl)
include(../../tools/ucddl.cmake)
ucddl_generate(device.cddl - dev device-msg)
ucddl_generate(device.cddl - dev device-direct --direct)
ucddl_generate(device.cddl device-print.options dev device-print --direct --names)

add_executable(firmware main.c device-msg.c)
target_link_libraries(firmware ucddl)

# The same with direct code (ucddl.py --direct): no tables, no generic encoder and decoder
add_executable(firmware-direct main.c device-direct.c)
target_compile_definitions(firmware-direct PRIVATE DIRECT)
target_link_libraries(firmware-direct ucddl)

# A history: its commands in a C array of 8 (device-array.options), or read item by item (device-stream.options). Only its decoder is linked:
# the size of a list with max= against stream, with the tables and with --direct. The direct files include the headers of the tables.
ucddl_generate(device.cddl device-array.options dev device-array)
ucddl_generate(device.cddl device-stream.options dev device-stream)
ucddl_generate(device.cddl device-array.options dev device-array-direct --direct --header device-array)
ucddl_generate(device.cddl device-stream.options dev device-stream-direct --direct --header device-stream)

foreach(list array stream)
	add_executable(firmware-${list} main.c device-${list}.c)
	target_compile_definitions(firmware-${list} PRIVATE HISTORY)
	target_link_libraries(firmware-${list} ucddl)

	add_executable(firmware-${list}-direct main.c device-${list}-direct.c)
	target_compile_definitions(firmware-${list}-direct PRIVATE HISTORY DIRECT)
	target_link_libraries(firmware-${list}-direct ucddl)
endforeach()
target_compile_definitions(firmware-stream PRIVATE STREAM)
target_compile_definitions(firmware-stream-direct PRIVATE STREAM)

# Direct, and the reading printed as text: firmware-json, -line, -yaml, -edn by the printers of ucddl.py (print= in device-print.options),
# firmware-print-json by ucddl_print_json() of the encoded message with the names (--names)
set(FORMS json line yaml edn print-json)
foreach(form ${FORMS})
	add_executable(firmware-${form} main.c device-print.c)
	list(FIND FORMS ${form} n)
	math(EXPR n "${n} + 1")
	target_compile_definitions(firmware-${form} PRIVATE PRINT=${n})
	target_link_libraries(firmware-${form} ucddl)
endforeach()

foreach(t firmware firmware-direct firmware-json firmware-line firmware-yaml firmware-edn firmware-print-json firmware-array
		firmware-array-direct firmware-stream firmware-stream-direct)
	add_custom_command(TARGET ${t} POST_BUILD
		COMMAND arm-none-eabi-size $<TARGET_FILE:${t}>
		COMMAND arm-none-eabi-nm --size-sort -S -t d $<TARGET_FILE:${t}>
		VERBATIM)
endforeach()
