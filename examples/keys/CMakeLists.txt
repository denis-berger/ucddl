ucddl_generate(keys.cddl - keys keys-msg --names)

add_executable(keys main.c keys-msg.c)
target_link_libraries(keys ucddl)
