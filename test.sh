#!/bin/bash

echo "=== Linux文件权限转换与分析工具测试 ==="
echo ""

# 测试1: 显示帮助信息
echo "测试1: 显示帮助信息"
./perm-wizard -h
echo "----------------------------------------"

# 测试2: 八进制转符号 - 基本权限
echo "测试2: 八进制转符号 - 基本权限"
./perm-wizard -o 755
./perm-wizard -o 644
./perm-wizard -o 700
./perm-wizard -o 600
echo "----------------------------------------"

# 测试3: 符号转八进制 - 基本权限
echo "测试3: 符号转八进制 - 基本权限"
./perm-wizard -s rwxr-xr-x
./perm-wizard -s rw-r--r--
./perm-wizard -s rwx------
./perm-wizard -s rw-------
echo "----------------------------------------"

# 测试4: 特殊权限位测试
echo "测试4: 特殊权限位测试"
./perm-wizard -o 4755  # SUID
./perm-wizard -o 2755  # SGID
./perm-wizard -o 1755  # Sticky Bit
./perm-wizard -o 6755  # SUID + SGID
./perm-wizard -o 7777  # 所有权限
echo "----------------------------------------"

# 测试5: 权限分析功能
echo "测试5: 权限分析功能"
./perm-wizard -a 755
./perm-wizard -a rwxr-xr-x
echo "----------------------------------------"

# 测试6: 安全审计测试
echo "测试6: 安全审计测试"
./perm-wizard -a 777  # 全开放权限
echo "----------------------------------------"

# 测试7: 文件分析测试
echo "测试7: 文件分析测试"
# 分析当前目录
./perm-wizard -f .
# 分析test.sh文件
./perm-wizard -f test.sh
echo "----------------------------------------"

# 测试8: 错误处理测试
echo "测试8: 错误处理测试"
# 无效的八进制数
./perm-wizard -o 888
# 无效的符号字符串
./perm-wizard -s rwxr-xr-
# 不存在的文件
./perm-wizard -f /nonexistent/file
echo "----------------------------------------"

echo "=== 测试完成 ==="