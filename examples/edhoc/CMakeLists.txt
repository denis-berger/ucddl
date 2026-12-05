# The CDDL of RFC 9528 is that of the tests, under the licence of tests/LICENSE-IETF
ucddl_generate(../../tests/edhoc.cddl edhoc.options edhoc edhoc-msg)

add_executable(edhoc main.c edhoc-msg.c)
target_link_libraries(edhoc ucddl)
