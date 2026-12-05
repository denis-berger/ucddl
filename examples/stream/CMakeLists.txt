ucddl_generate(log.cddl - stream log-msg)

add_executable(stream main.c log-msg.c)
target_link_libraries(stream ucddl)
