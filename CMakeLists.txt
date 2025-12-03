# CMake 最低版本要求
cmake_minimum_required(VERSION 3.10)

# 项目名称
project(perm-wizard VERSION 1.0)

# 设置C++标准
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# 包含头文件目录
include_directories(include)

# 查找源文件
file(GLOB SOURCES "src/*.cpp")

# 创建可执行文件
add_executable(perm-wizard ${SOURCES})

# 设置输出目录
set_target_properties(perm-wizard PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
)

# 安装配置
install(TARGETS perm-wizard DESTINATION bin)

# 测试配置（可选）
enable_testing()
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()