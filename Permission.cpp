#include "Permission.h"
#include <sys/stat.h>
#include <iostream>
#include <sstream>
#include <vector>

// 权限位掩码定义
const int OWNER_READ = 0400;
const int OWNER_WRITE = 0200;
const int OWNER_EXECUTE = 0100;

const int GROUP_READ = 0040;
const int GROUP_WRITE = 0020;
const int GROUP_EXECUTE = 0010;

const int OTHER_READ = 0004;
const int OTHER_WRITE = 0002;
const int OTHER_EXECUTE = 0001;

const int SUID = 04000;
const int SGID = 02000;
const int STICKY_BIT = 01000;

// 构造函数
Permission::Permission() : permissions_(0) {
}

Permission::Permission(int octal) : permissions_(0) {
    if (isValidOctal(octal)) {
        permissions_ = octal;
    } else {
        std::cerr << "错误：无效的八进制权限值" << std::endl;
    }
}

Permission::Permission(const std::string& symbolic) : permissions_(0) {
    if (isValidSymbolic(symbolic)) {
        // 解析符号权限字符串
        int i = 0;
        
        // 解析特殊权限位
        if (symbolic.length() == 10) {
            switch (symbolic[i++]) {
                case 's': permissions_ |= SUID | OWNER_EXECUTE; break;
                case 'S': permissions_ |= SUID; break;
                case 't': permissions_ |= STICKY_BIT | OTHER_EXECUTE; break;
                case 'T': permissions_ |= STICKY_BIT; break;
                case 'r': permissions_ |= OWNER_READ; i--; break; // 没有特殊权限位
                default: break;
            }
        }
        
        // 解析所有者权限
        if (symbolic[i] == 'r') {
            permissions_ |= OWNER_READ;
        }
        i++;
        if (symbolic[i] == 'w') {
            permissions_ |= OWNER_WRITE;
        }
        i++;
        if (symbolic[i] == 'x') {
            permissions_ |= OWNER_EXECUTE;
        } else if (symbolic[i] == 's') {
            permissions_ |= SUID | OWNER_EXECUTE;
        } else if (symbolic[i] == 'S') {
            permissions_ |= SUID;
        }
        i++;
        
        // 解析所属组权限
        if (symbolic[i] == 'r') {
            permissions_ |= GROUP_READ;
        }
        i++;
        if (symbolic[i] == 'w') {
            permissions_ |= GROUP_WRITE;
        }
        i++;
        if (symbolic[i] == 'x') {
            permissions_ |= GROUP_EXECUTE;
        } else if (symbolic[i] == 's') {
            permissions_ |= SGID | GROUP_EXECUTE;
        } else if (symbolic[i] == 'S') {
            permissions_ |= SGID;
        }
        i++;
        
        // 解析其他人权限
        if (symbolic[i] == 'r') {
            permissions_ |= OTHER_READ;
        }
        i++;
        if (symbolic[i] == 'w') {
            permissions_ |= OTHER_WRITE;
        }
        i++;
        if (symbolic[i] == 'x') {
            permissions_ |= OTHER_EXECUTE;
        } else if (symbolic[i] == 't') {
            permissions_ |= STICKY_BIT | OTHER_EXECUTE;
        } else if (symbolic[i] == 'T') {
            permissions_ |= STICKY_BIT;
        }
    } else {
        std::cerr << "错误：无效的符号权限字符串" << std::endl;
    }
}

// 析构函数
Permission::~Permission() {
}

// 转换为八进制
int Permission::toOctal() const {
    return permissions_;
}

// 转换为符号表示
std::string Permission::toSymbolic() const {
    std::string symbolic;
    
    // 处理特殊权限位（变量已直接在后续代码中使用，无需单独定义）
    
    // 构建符号字符串
    symbolic += '-'; // 第一个字符是文件类型，这里固定为'-'
    
    // 所有者权限
    symbolic += (permissions_ & OWNER_READ) ? 'r' : '-';
    symbolic += (permissions_ & OWNER_WRITE) ? 'w' : '-';
    if (permissions_ & SUID) {
        symbolic += (permissions_ & OWNER_EXECUTE) ? 's' : 'S';
    } else {
        symbolic += (permissions_ & OWNER_EXECUTE) ? 'x' : '-';
    }
    
    // 所属组权限
    symbolic += (permissions_ & GROUP_READ) ? 'r' : '-';
    symbolic += (permissions_ & GROUP_WRITE) ? 'w' : '-';
    if (permissions_ & SGID) {
        symbolic += (permissions_ & GROUP_EXECUTE) ? 's' : 'S';
    } else {
        symbolic += (permissions_ & GROUP_EXECUTE) ? 'x' : '-';
    }
    
    // 其他人权限
    symbolic += (permissions_ & OTHER_READ) ? 'r' : '-';
    symbolic += (permissions_ & OTHER_WRITE) ? 'w' : '-';
    if (permissions_ & STICKY_BIT) {
        symbolic += (permissions_ & OTHER_EXECUTE) ? 't' : 'T';
    } else {
        symbolic += (permissions_ & OTHER_EXECUTE) ? 'x' : '-';
    }
    
    return symbolic;
}

// 从文件读取权限
bool Permission::fromFile(const std::string& filePath) {
    struct stat fileStat;
    if (stat(filePath.c_str(), &fileStat) == 0) {
        permissions_ = fileStat.st_mode & (07777); // 只获取权限位
        return true;
    } else {
        perror("stat错误");
        return false;
    }
}

// 获取语义解释
std::string Permission::getSemanticExplanation() const {
    std::ostringstream explanation;
    
    explanation << "所有者权限：";
    if (hasOwnerRead()) explanation << "读 ";
    if (hasOwnerWrite()) explanation << "写 ";
    if (hasOwnerExecute()) explanation << "执行 ";
    if (hasSUID()) explanation << "SUID ";
    explanation << std::endl;
    
    explanation << "所属组权限：";
    if (hasGroupRead()) explanation << "读 ";
    if (hasGroupWrite()) explanation << "写 ";
    if (hasGroupExecute()) explanation << "执行 ";
    if (hasSGID()) explanation << "SGID ";
    explanation << std::endl;
    
    explanation << "其他人权限：";
    if (hasOtherRead()) explanation << "读 ";
    if (hasOtherWrite()) explanation << "写 ";
    if (hasOtherExecute()) explanation << "执行 ";
    if (hasStickyBit()) explanation << "Sticky Bit ";
    explanation << std::endl;
    
    return explanation.str();
}

// 获取安全审计
std::string Permission::getSecurityAudit() const {
    std::ostringstream audit;
    
    // 检查全开放权限
    if ((permissions_ & 0777) == 0777) {
        audit << "安全警告：文件设置了全开放权限(777)，任何人都可以读取、写入和执行此文件！" << std::endl;
    }
    
    // 检查所有者写权限是否开放给其他人
    if ((permissions_ & OTHER_WRITE) != 0) {
        audit << "安全警告：文件对其他人开放了写权限，存在被恶意修改的风险！" << std::endl;
    }
    
    // 检查SUID权限
    if (hasSUID()) {
        audit << "安全警告：文件设置了SUID权限，普通用户执行此文件时将获得文件所有者的权限！" << std::endl;
    }
    
    // 检查SGID权限
    if (hasSGID()) {
        audit << "安全警告：文件设置了SGID权限，普通用户执行此文件时将获得文件所属组的权限！" << std::endl;
    }
    
    // 检查Sticky Bit
    if (hasStickyBit()) {
        audit << "信息：文件设置了Sticky Bit，只有文件所有者、root用户和目录所有者才能删除或重命名此文件。" << std::endl;
    }
    
    return audit.str();
}

// 权限检查函数
bool Permission::hasOwnerRead() const {
    return (permissions_ & OWNER_READ) != 0;
}

bool Permission::hasOwnerWrite() const {
    return (permissions_ & OWNER_WRITE) != 0;
}

bool Permission::hasOwnerExecute() const {
    return (permissions_ & OWNER_EXECUTE) != 0;
}

bool Permission::hasGroupRead() const {
    return (permissions_ & GROUP_READ) != 0;
}

bool Permission::hasGroupWrite() const {
    return (permissions_ & GROUP_WRITE) != 0;
}

bool Permission::hasGroupExecute() const {
    return (permissions_ & GROUP_EXECUTE) != 0;
}

bool Permission::hasOtherRead() const {
    return (permissions_ & OTHER_READ) != 0;
}

bool Permission::hasOtherWrite() const {
    return (permissions_ & OTHER_WRITE) != 0;
}

bool Permission::hasOtherExecute() const {
    return (permissions_ & OTHER_EXECUTE) != 0;
}

bool Permission::hasSUID() const {
    return (permissions_ & SUID) != 0;
}

bool Permission::hasSGID() const {
    return (permissions_ & SGID) != 0;
}

bool Permission::hasStickyBit() const {
    return (permissions_ & STICKY_BIT) != 0;
}

// 权限修改函数
void Permission::setOwnerRead(bool value) {
    if (value) {
        permissions_ |= OWNER_READ;
    } else {
        permissions_ &= ~OWNER_READ;
    }
}

void Permission::setOwnerWrite(bool value) {
    if (value) {
        permissions_ |= OWNER_WRITE;
    } else {
        permissions_ &= ~OWNER_WRITE;
    }
}

void Permission::setOwnerExecute(bool value) {
    if (value) {
        permissions_ |= OWNER_EXECUTE;
    } else {
        permissions_ &= ~OWNER_EXECUTE;
    }
}

void Permission::setGroupRead(bool value) {
    if (value) {
        permissions_ |= GROUP_READ;
    } else {
        permissions_ &= ~GROUP_READ;
    }
}

void Permission::setGroupWrite(bool value) {
    if (value) {
        permissions_ |= GROUP_WRITE;
    } else {
        permissions_ &= ~GROUP_WRITE;
    }
}

void Permission::setGroupExecute(bool value) {
    if (value) {
        permissions_ |= GROUP_EXECUTE;
    } else {
        permissions_ &= ~GROUP_EXECUTE;
    }
}

void Permission::setOtherRead(bool value) {
    if (value) {
        permissions_ |= OTHER_READ;
    } else {
        permissions_ &= ~OTHER_READ;
    }
}

void Permission::setOtherWrite(bool value) {
    if (value) {
        permissions_ |= OTHER_WRITE;
    } else {
        permissions_ &= ~OTHER_WRITE;
    }
}

void Permission::setOtherExecute(bool value) {
    if (value) {
        permissions_ |= OTHER_EXECUTE;
    } else {
        permissions_ &= ~OTHER_EXECUTE;
    }
}

void Permission::setSUID(bool value) {
    if (value) {
        permissions_ |= SUID;
    } else {
        permissions_ &= ~SUID;
    }
}

void Permission::setSGID(bool value) {
    if (value) {
        permissions_ |= SGID;
    } else {
        permissions_ &= ~SGID;
    }
}

void Permission::setStickyBit(bool value) {
    if (value) {
        permissions_ |= STICKY_BIT;
    } else {
        permissions_ &= ~STICKY_BIT;
    }
}

// 合法性校验函数
bool Permission::isValidOctal(int octal) const {
    return (octal >= 0 && octal <= 07777);
}

bool Permission::isValidSymbolic(const std::string& symbolic) const {
    // 符号权限字符串长度应为9或10
    if (symbolic.length() != 9 && symbolic.length() != 10) {
        return false;
    }
    
    // 检查字符串中的字符是否合法
    for (char c : symbolic) {
        if (c != '-' && c != 'r' && c != 'w' && c != 'x' && c != 's' && c != 'S' && c != 't' && c != 'T') {
            return false;
        }
    }
    
    return true;
}

// 辅助函数：获取权限对应的符号
char Permission::getSymbolForPermission(int mask, int executeMask, char lower, char upper) const {
    if ((permissions_ & mask) != 0) {
        return ((permissions_ & executeMask) != 0) ? lower : upper;
    } else {
        return '-';
    }
}