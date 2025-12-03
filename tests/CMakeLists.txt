# 查找Google Test
find_package(GTest REQUIRED)
include_directories(${GTEST_INCLUDE_DIRS})

# 创建测试可执行文件
add_executable(test_permission test_permission.cpp)

# 链接Google Test和Permission库
target_link_libraries(test_permission ${GTEST_LIBRARIES} pthread)

# 添加测试
add_test(NAME PermissionTest COMMAND test_permission)

# 设置输出目录
set_target_properties(test_permission PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
)