# The CDDL of RFC 9052 is that of the tests, under the licence of tests/LICENSE-IETF
ucddl_generate(../../tests/cose.cddl cose.options cose cose-msg --names)

add_executable(cose main.c cose-msg.c)
target_link_libraries(cose ucddl)
