# The CDDL of RFC 8428 is that of the tests, under the licence of tests/LICENSE-IETF
ucddl_generate(../../tests/senml.cddl senml.options senml senml-msg --names)

add_executable(senml main.c senml-msg.c)
target_link_libraries(senml ucddl)
