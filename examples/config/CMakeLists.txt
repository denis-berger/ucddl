ucddl_generate(config.cddl config.options cfg config-msg --names)

add_executable(config main.c config-msg.c)
target_link_libraries(config ucddl)
