ucddl_generate(sensor.cddl - hello sensor-msg --names)

add_executable(hello main.c sensor-msg.c)
target_link_libraries(hello ucddl)
