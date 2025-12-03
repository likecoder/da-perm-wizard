# 编译器设置
CC = g++
CFLAGS = -Wall -Wextra -std=c++11 -pedantic
LDFLAGS = -pthread

# 目标文件
TARGET = perm-wizard

# 源文件
SOURCES = main.cpp Permissions.cpp FileAnalyzer.cpp

# 头文件
HEADERS = Permissions.h FileAnalyzer.h

# 目标文件列表
OBJECTS = $(SOURCES:.cpp=.o)

# 默认目标
all: $(TARGET)

# 链接目标文件生成可执行文件
$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) $(OBJECTS) -o $(TARGET) $(LDFLAGS)

# 编译源文件生成目标文件
%.o: %.cpp $(HEADERS)
	$(CC) $(CFLAGS) -c $< -o $@

# 清理目标文件和可执行文件
clean:
	rm -f $(OBJECTS) $(TARGET)

# 安装到系统目录
install: $(TARGET)
	cp $(TARGET) /usr/local/bin/

# 卸载
uninstall:
	rm -f /usr/local/bin/$(TARGET)

.PHONY: all clean install uninstall