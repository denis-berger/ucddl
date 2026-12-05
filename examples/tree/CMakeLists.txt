ucddl_generate(tree.cddl - tree tree-msg --names)

add_executable(tree main.c tree-msg.c)
target_link_libraries(tree ucddl)
