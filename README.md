# Linux文件权限转换与分析工具 (perm-wizard)

一个功能强大的Linux文件权限转换与分析工具，支持八进制与符号权限的双向转换，特殊权限位处理，文件系统权限读取，以及安全审计功能。

## 功能特性

### 1. 权限转换
- **八进制到符号转换**: 将八进制权限（如755）转换为符号格式（如-rwxr-xr-x）
- **符号到八进制转换**: 将符号权限（如-rwxr-xr-x）转换为八进制格式（如755）
- **支持四位八进制**: 完全支持SUID、SGID和Sticky Bit等特殊权限位

### 2. 特殊权限位处理
- **SUID (Set User ID)**: 执行文件时以文件所有者身份运行
- **SGID (Set Group ID)**: 执行文件时以文件所属组身份运行
- **Sticky Bit**: 防止删除非所有者的文件
- **智能大小写处理**: 根据执行权限位自动显示小写（s/t）或大写（S/T）

### 3. 语义解释与安全审计
- **自然语言描述**: 将权限位翻译为易于理解的自然语言
- **安全审计**: 检测潜在的安全风险，如全开放权限、SUID设置等
- **风险等级**: 区分高风险、警告和安全三种等级的审计结果

### 4. 文件系统分析
- **直接读取文件权限**: 使用Linux系统调用stat函数获取实际文件的元数据
- **路径支持**: 允许用户输入文件路径直接分析文件权限
- **错误处理**: 优雅处理文件不存在或权限不足的情况

### 5. 面向对象设计
- **权限集合类**: 使用Permission类封装所有权限相关操作
- **位运算实现**: 所有权限判断与修改基于位运算（与、或、移位）
- **高效性能**: 避免使用复杂的条件分支和字符串匹配

## 技术实现

### 核心类结构

```cpp
class Permission {
private:
    unsigned int permissions; // 使用32位整数存储权限位
    
    // 权限位掩码
    static const unsigned int READ = 0x0004;
    static const unsigned int WRITE = 0x0002;
    static const unsigned int EXECUTE = 0x0001;
    static const unsigned int SUID = 0x0400;
    static const unsigned int SGID = 0x0200;
    static const unsigned int STICKY = 0x0100;
    
    // 权限位偏移量
    static const unsigned int OWNER_OFFSET = 6;
    static const unsigned int GROUP_OFFSET = 3;
    static const unsigned int OTHER_OFFSET = 0;
    
public:
    // 构造函数
    Permission();
    Permission(unsigned int octal);
    Permission(const std::string& permissionString);
    
    // 转换方法
    void fromOctal(unsigned int octal);
    void fromSymbolic(const std::string& symbolic);
    unsigned int toOctal() const;
    std::string toSymbolic() const;
    
    // 文件操作
    bool fromFile(const std::string& filePath);
    
    // 分析方法
    std::string getDescription() const;
    std::string performSecurityAudit() const;
    
    // 权限检查与设置方法
    bool hasOwnerRead() const;
    void setOwnerRead(bool enable);
    // ... 其他权限检查与设置方法
};
```

### 位运算实现示例

```cpp
// 检查所有者读权限
bool Permission::hasOwnerRead() const {
    return permissions & (READ << OWNER_OFFSET);
}

// 设置所有者写权限
void Permission::setOwnerWrite(bool enable) {
    if (enable) {
        permissions |= WRITE << OWNER_OFFSET;
    } else {
        permissions &= ~(WRITE << OWNER_OFFSET);
    }
}
```

## 安装与构建

### 依赖要求
- Linux操作系统
- C++11或更高版本
- CMake 3.10或更高版本
- Google Test（用于单元测试，可选）

### 构建步骤

1. **克隆项目**
   ```bash
   git clone <repository-url>
   cd perm-wizard
   ```

2. **创建构建目录**
   ```bash
   mkdir -p build
   cd build
   ```

3. **配置CMake**
   ```bash
   cmake ..
   ```

4. **编译项目**
   ```bash
   make
   ```

5. **安装（可选）**
   ```bash
   sudo make install
   ```

## 使用指南

### 命令行选项

```
用法: perm-wizard [选项] [参数]

选项:
  -h, --help              显示帮助信息
  -o, --octal <数值>      将八进制权限转换为符号格式
  -s, --symbolic <字符串> 将符号权限转换为八进制格式
  -f, --file <路径>       分析指定文件的权限
  -a, --audit <权限>      对指定权限进行安全审计
```

### 使用示例

#### 1. 八进制到符号转换
```bash
perm-wizard -o 755
```

输出:
```
八进制权限: 0755
符号权限: -rwxr-xr-x
权限描述:
所有者权限: 读 写 执行 
所属组权限: 读 执行 
其他人权限: 读 执行 

安全审计:
[安全] 未发现明显的权限安全问题
```

#### 2. 符号到八进制转换
```bash
perm-wizard -s "-rwxr-xr-x"
```

输出:
```
符号权限: -rwxr-xr-x
八进制权限: 0755
权限描述:
所有者权限: 读 写 执行 
所属组权限: 读 执行 
其他人权限: 读 执行 

安全审计:
[安全] 未发现明显的权限安全问题
```

#### 3. 分析文件权限
```bash
perm-wizard -f /etc/passwd
```

输出:
```
文件: /etc/passwd
八进制权限: 0644
符号权限: -rw-r--r--
权限描述:
所有者权限: 读 写 
所属组权限: 读 
其他人权限: 读 

安全审计:
[安全] 未发现明显的权限安全问题
```

#### 4. 安全审计
```bash
perm-wizard -a 777
```

输出:
```
权限: 777
符号格式: -rwxrwxrwx
八进制格式: 0777

安全审计结果:
[高风险] 全开放权限 (0777): 任何人都可以读、写、执行此文件
[警告] 其他人有写权限: 可能导致未授权修改
```

#### 5. 特殊权限位处理
```bash
perm-wizard -o 4755
```

输出:
```
八进制权限: 04755
符号权限: -rwsr-xr-x
权限描述:
所有者权限: 读 写 执行 (SUID) 
所属组权限: 读 执行 
其他人权限: 读 执行 

安全审计:
[高风险] SUID位已设置: 执行文件时将以文件所有者身份运行
```

## 安全审计规则

### 高风险
- **全开放权限 (0777)**: 任何人都可以读、写、执行此文件
- **SUID位设置在可执行文件上**: 执行文件时将以文件所有者身份运行

### 警告
- **其他人有写权限**: 可能导致未授权修改
- **SGID位设置在可执行文件上**: 执行文件时将以文件所属组身份运行

### 异常
- **SUID位设置但所有者无执行权限**: SUID位不会生效
- **SGID位设置但所属组无执行权限**: SGID位不会生效
- **Sticky位设置但其他人无执行权限**: Sticky位不会生效

## 代码结构

```
perm-wizard/
├── include/
│   └── Permission.h          # 权限类头文件
├── src/
│   ├── Permission.cpp        # 权限类实现
│   └── main.cpp              # 主程序入口
├── tests/
│   ├── test_permission.cpp   # 单元测试
│   └── CMakeLists.txt        # 测试项目配置
├── build/                    # 构建目录
├── CMakeLists.txt            # 主项目配置
└── README.md                 # 项目说明文档
```

## 开发说明

### 扩展功能
- 可以添加更多的安全审计规则
- 可以支持更多的文件类型识别
- 可以添加图形用户界面
- 可以支持批量文件权限分析

### 注意事项
- 本工具需要在Linux环境下运行，因为使用了Linux特定的系统调用
- 读取文件权限需要相应的访问权限
- 特殊权限位的设置需要超级用户权限

## 许可证

MIT License

## 作者

[Your Name]