#ifndef PERMISSIONS_H
#define PERMISSIONS_H

#include <string>
#include <vector>
#include <stdint.h>

class Permissions {
private:
    uint16_t mode; // 存储权限位，包括特殊权限位

    // 权限位掩码定义
    enum Mask {
        // 基本权限位
        OWNER_READ = 00400,
        OWNER_WRITE = 00200,
        OWNER_EXEC = 00100,
        GROUP_READ = 00040,
        GROUP_WRITE = 00020,
        GROUP_EXEC = 00010,
        OTHER_READ = 00004,
        OTHER_WRITE = 00002,
        OTHER_EXEC = 00001,
        
        // 特殊权限位
        SUID = 04000,
        SGID = 02000,
        STICKY = 01000,
        
        // 掩码
        BASIC_MASK = 00777,
        SPECIAL_MASK = 07000
    };

public:
    // 构造函数
    Permissions();
    Permissions(uint16_t mode);
    
    // 从八进制字符串创建权限对象
    static Permissions fromOctalString(const std::string& octalStr);
    
    // 从符号字符串创建权限对象
    static Permissions fromSymbolicString(const std::string& symbolicStr);
    
    // 转换为八进制字符串
    std::string toOctalString() const;
    
    // 转换为符号字符串
    std::string toSymbolicString() const;
    
    // 获取权限数值
    uint16_t getMode() const;
    
    // 检查是否有特定权限
    bool hasOwnerRead() const;
    bool hasOwnerWrite() const;
    bool hasOwnerExec() const;
    bool hasGroupRead() const;
    bool hasGroupWrite() const;
    bool hasGroupExec() const;
    bool hasOtherRead() const;
    bool hasOtherWrite() const;
    bool hasOtherExec() const;
    bool hasSUID() const;
    bool hasSGID() const;
    bool hasSticky() const;
    
    // 设置权限
    void setOwnerRead(bool value);
    void setOwnerWrite(bool value);
    void setOwnerExec(bool value);
    void setGroupRead(bool value);
    void setGroupWrite(bool value);
    void setGroupExec(bool value);
    void setOtherRead(bool value);
    void setOtherWrite(bool value);
    void setOtherExec(bool value);
    void setSUID(bool value);
    void setSGID(bool value);
    void setSticky(bool value);
    
    // 权限描述
    std::string getDescription() const;
    
    // 安全检查
    std::vector<std::string> checkSecurity() const;
};

#endif // PERMISSIONS_H