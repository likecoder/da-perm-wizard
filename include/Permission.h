#ifndef PERMISSION_H
#define PERMISSION_H

#include <string>
#include <stdexcept>

class Permission {
private:
    // 使用32位整数存储权限位，实际使用低12位
    unsigned int permissions;

    // 权限位掩码定义
    static const unsigned int READ = 0x0004;    // 读权限
    static const unsigned int WRITE = 0x0002;   // 写权限
    static const unsigned int EXECUTE = 0x0001; // 执行权限
    
    // 特殊权限位掩码
    static const unsigned int SUID = 0x0400;    // Set User ID
    static const unsigned int SGID = 0x0200;    // Set Group ID
    static const unsigned int STICKY = 0x0100;  // Sticky Bit
    
    // 权限位偏移量
    static const unsigned int OWNER_OFFSET = 6;
    static const unsigned int GROUP_OFFSET = 3;
    static const unsigned int OTHER_OFFSET = 0;

    // 验证八进制字符串的有效性
    bool isValidOctalString(const std::string& octal) const;
    
    // 验证符号字符串的有效性
    bool isValidSymbolicString(const std::string& symbolic) const;
    
    // 从符号字符串解析权限
    void parseSymbolicString(const std::string& symbolic);
    
    // 获取指定用户组的权限位
    unsigned int getPermissionsForGroup(unsigned int groupOffset) const;
    
    // 设置指定用户组的权限位
    void setPermissionsForGroup(unsigned int groupOffset, unsigned int perms);

public:
    // 构造函数
    Permission();
    Permission(unsigned int octal);
    Permission(const std::string& permissionString);
    
    // 从八进制数值设置权限
    void fromOctal(unsigned int octal);
    
    // 从符号字符串设置权限
    void fromSymbolic(const std::string& symbolic);
    
    // 转换为八进制数值
    unsigned int toOctal() const;
    
    // 转换为符号字符串
    std::string toSymbolic() const;
    
    // 从文件路径读取权限
    bool fromFile(const std::string& filePath);
    
    // 获取权限的自然语言描述
    std::string getDescription() const;
    
    // 执行安全审计
    std::string performSecurityAudit() const;
    
    // 权限检查方法
    bool hasOwnerRead() const;
    bool hasOwnerWrite() const;
    bool hasOwnerExecute() const;
    
    bool hasGroupRead() const;
    bool hasGroupWrite() const;
    bool hasGroupExecute() const;
    
    bool hasOtherRead() const;
    bool hasOtherWrite() const;
    bool hasOtherExecute() const;
    
    bool hasSUID() const;
    bool hasSGID() const;
    bool hasSticky() const;
    
    // 权限设置方法
    void setOwnerRead(bool enable);
    void setOwnerWrite(bool enable);
    void setOwnerExecute(bool enable);
    
    void setGroupRead(bool enable);
    void setGroupWrite(bool enable);
    void setGroupExecute(bool enable);
    
    void setOtherRead(bool enable);
    void setOtherWrite(bool enable);
    void setOtherExecute(bool enable);
    
    void setSUID(bool enable);
    void setSGID(bool enable);
    void setSticky(bool enable);
};

#endif // PERMISSION_H