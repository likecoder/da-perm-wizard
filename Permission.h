#ifndef PERMISSION_H
#define PERMISSION_H

#include <string>
#include <iostream>

class Permission {
public:
    // 构造函数
    Permission();
    Permission(int octal);
    Permission(const std::string& symbolic);
    
    // 析构函数
    ~Permission();
    
    // 转换函数
    int toOctal() const;
    std::string toSymbolic() const;
    
    // 文件系统功能
    bool fromFile(const std::string& filePath);
    
    // 语义解释
    std::string getSemanticExplanation() const;
    
    // 安全审计
    std::string getSecurityAudit() const;
    
    // 权限检查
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
    bool hasStickyBit() const;
    
    // 权限修改
    void setOwnerRead(bool value);
    void setOwnerWrite(bool value);
    void setOwnerExecute(bool value);
    
    void setGroupRead(bool value);
    void setGroupWrite(bool value);
    void setGroupExecute(bool value);
    
    void setOtherRead(bool value);
    void setOtherWrite(bool value);
    void setOtherExecute(bool value);
    
    void setSUID(bool value);
    void setSGID(bool value);
    void setStickyBit(bool value);
    
private:
    // 权限位存储
    int permissions_;
    
    // 合法性校验
    bool isValidOctal(int octal) const;
    bool isValidSymbolic(const std::string& symbolic) const;
    
    // 辅助函数
    char getSymbolForPermission(int mask, int executeMask, char lower, char upper) const;
};

#endif // PERMISSION_H