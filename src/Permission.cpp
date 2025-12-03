#include "Permission.h"
#include <sstream>
#include <cctype>
#include <sys/stat.h>
#include <unistd.h>

// 构造函数实现
Permission::Permission() : permissions(0) {}

Permission::Permission(unsigned int octal) {
    fromOctal(octal);
}

Permission::Permission(const std::string& permissionString) {
    if (isValidOctalString(permissionString)) {
        fromOctal(std::stoi(permissionString, nullptr, 8));
    } else if (isValidSymbolicString(permissionString)) {
        fromSymbolic(permissionString);
    } else {
        throw std::invalid_argument("Invalid permission string format");
    }
}

// 验证八进制字符串
bool Permission::isValidOctalString(const std::string& octal) const {
    if (octal.empty() || octal.length() > 4) {
        return false;
    }
    
    for (char c : octal) {
        if (!std::isdigit(c) || c < '0' || c > '7') {
            return false;
        }
    }
    
    return true;
}

// 验证符号字符串
bool Permission::isValidSymbolicString(const std::string& symbolic) const {
    if (symbolic.length() != 10) {
        return false;
    }
    
    // 检查文件类型字符
    if (symbolic[0] != '-' && symbolic[0] != 'd' && symbolic[0] != 'l' && 
        symbolic[0] != 'b' && symbolic[0] != 'c' && symbolic[0] != 's' && 
        symbolic[0] != 'p' && symbolic[0] != 'f') {
        return false;
    }
    
    // 检查权限位
    for (int i = 1; i < 10; ++i) {
        if (i % 3 == 1) { // 读权限位
            if (symbolic[i] != 'r' && symbolic[i] != '-') {
                return false;
            }
        } else if (i % 3 == 2) { // 写权限位
            if (symbolic[i] != 'w' && symbolic[i] != '-') {
                return false;
            }
        } else { // 执行权限位或特殊权限位
            if (symbolic[i] != 'x' && symbolic[i] != '-' && 
                symbolic[i] != 's' && symbolic[i] != 'S' && 
                symbolic[i] != 't' && symbolic[i] != 'T') {
                return false;
            }
        }
    }
    
    return true;
}

// 从八进制数值设置权限
void Permission::fromOctal(unsigned int octal) {
    if (octal > 07777) { // 最大权限值为07777
        throw std::invalid_argument("Permission value out of range (0-07777)");
    }
    permissions = octal;
}

// 从符号字符串解析权限
void Permission::parseSymbolicString(const std::string& symbolic) {
    permissions = 0;
    
    // 解析所有者权限
    if (symbolic[1] == 'r') permissions |= READ << OWNER_OFFSET;
    if (symbolic[2] == 'w') permissions |= WRITE << OWNER_OFFSET;
    if (symbolic[3] == 'x' || symbolic[3] == 's') permissions |= EXECUTE << OWNER_OFFSET;
    if (symbolic[3] == 's' || symbolic[3] == 'S') permissions |= SUID;
    
    // 解析所属组权限
    if (symbolic[4] == 'r') permissions |= READ << GROUP_OFFSET;
    if (symbolic[5] == 'w') permissions |= WRITE << GROUP_OFFSET;
    if (symbolic[6] == 'x' || symbolic[6] == 's') permissions |= EXECUTE << GROUP_OFFSET;
    if (symbolic[6] == 's' || symbolic[6] == 'S') permissions |= SGID;
    
    // 解析其他人权限
    if (symbolic[7] == 'r') permissions |= READ << OTHER_OFFSET;
    if (symbolic[8] == 'w') permissions |= WRITE << OTHER_OFFSET;
    if (symbolic[9] == 'x' || symbolic[9] == 't') permissions |= EXECUTE << OTHER_OFFSET;
    if (symbolic[9] == 't' || symbolic[9] == 'T') permissions |= STICKY;
}

// 从符号字符串设置权限
void Permission::fromSymbolic(const std::string& symbolic) {
    if (!isValidSymbolicString(symbolic)) {
        throw std::invalid_argument("Invalid symbolic permission string");
    }
    parseSymbolicString(symbolic);
}

// 转换为八进制数值
unsigned int Permission::toOctal() const {
    return permissions;
}

// 转换为符号字符串
std::string Permission::toSymbolic() const {
    std::string symbolic = "----------";
    
    // 设置文件类型为普通文件（实际应用中应从文件元数据获取）
    symbolic[0] = '-';
    
    // 处理所有者权限
    symbolic[1] = (permissions & (READ << OWNER_OFFSET)) ? 'r' : '-';
    symbolic[2] = (permissions & (WRITE << OWNER_OFFSET)) ? 'w' : '-';
    if (permissions & SUID) {
        symbolic[3] = (permissions & (EXECUTE << OWNER_OFFSET)) ? 's' : 'S';
    } else {
        symbolic[3] = (permissions & (EXECUTE << OWNER_OFFSET)) ? 'x' : '-';
    }
    
    // 处理所属组权限
    symbolic[4] = (permissions & (READ << GROUP_OFFSET)) ? 'r' : '-';
    symbolic[5] = (permissions & (WRITE << GROUP_OFFSET)) ? 'w' : '-';
    if (permissions & SGID) {
        symbolic[6] = (permissions & (EXECUTE << GROUP_OFFSET)) ? 's' : 'S';
    } else {
        symbolic[6] = (permissions & (EXECUTE << GROUP_OFFSET)) ? 'x' : '-';
    }
    
    // 处理其他人权限
    symbolic[7] = (permissions & (READ << OTHER_OFFSET)) ? 'r' : '-';
    symbolic[8] = (permissions & (WRITE << OTHER_OFFSET)) ? 'w' : '-';
    if (permissions & STICKY) {
        symbolic[9] = (permissions & (EXECUTE << OTHER_OFFSET)) ? 't' : 'T';
    } else {
        symbolic[9] = (permissions & (EXECUTE << OTHER_OFFSET)) ? 'x' : '-';
    }
    
    return symbolic;
}

// 从文件路径读取权限
bool Permission::fromFile(const std::string& filePath) {
    struct stat fileStat;
    if (stat(filePath.c_str(), &fileStat) != 0) {
        return false;
    }
    permissions = fileStat.st_mode & 07777; // 只保留权限位
    return true;
}

// 获取指定用户组的权限位
unsigned int Permission::getPermissionsForGroup(unsigned int groupOffset) const {
    return (permissions >> groupOffset) & 0x07;
}

// 设置指定用户组的权限位
void Permission::setPermissionsForGroup(unsigned int groupOffset, unsigned int perms) {
    // 清除该用户组的现有权限
    permissions &= ~(0x07 << groupOffset);
    // 设置新权限
    permissions |= (perms & 0x07) << groupOffset;
}

// 获取权限的自然语言描述
std::string Permission::getDescription() const {
    std::ostringstream desc;
    
    // 描述所有者权限
    desc << "所有者权限: ";
    if (hasOwnerRead()) desc << "读 ";
    if (hasOwnerWrite()) desc << "写 ";
    if (hasOwnerExecute()) desc << "执行 ";
    if (hasSUID()) desc << "(SUID) ";
    desc << "\n";
    
    // 描述所属组权限
    desc << "所属组权限: ";
    if (hasGroupRead()) desc << "读 ";
    if (hasGroupWrite()) desc << "写 ";
    if (hasGroupExecute()) desc << "执行 ";
    if (hasSGID()) desc << "(SGID) ";
    desc << "\n";
    
    // 描述其他人权限
    desc << "其他人权限: ";
    if (hasOtherRead()) desc << "读 ";
    if (hasOtherWrite()) desc << "写 ";
    if (hasOtherExecute()) desc << "执行 ";
    if (hasSticky()) desc << "(Sticky Bit) ";
    desc << "\n";
    
    return desc.str();
}

// 执行安全审计
std::string Permission::performSecurityAudit() const {
    std::ostringstream audit;
    bool hasWarning = false;
    
    // 检查全开放权限 (0777)
    if (permissions == 0777) {
        audit << "[高风险] 全开放权限 (0777): 任何人都可以读、写、执行此文件\n";
        hasWarning = true;
    }
    
    // 检查其他人有写权限
    if (hasOtherWrite()) {
        audit << "[警告] 其他人有写权限: 可能导致未授权修改\n";
        hasWarning = true;
    }
    
    // 检查SUID位设置在可执行文件上
    if (hasSUID() && hasOwnerExecute()) {
        audit << "[高风险] SUID位已设置: 执行文件时将以文件所有者身份运行\n";
        hasWarning = true;
    }
    
    // 检查SGID位设置在可执行文件上
    if (hasSGID() && hasGroupExecute()) {
        audit << "[警告] SGID位已设置: 执行文件时将以文件所属组身份运行\n";
        hasWarning = true;
    }
    
    // 检查SUID位设置但无执行权限
    if (hasSUID() && !hasOwnerExecute()) {
        audit << "[异常] SUID位已设置但所有者无执行权限\n";
        hasWarning = true;
    }
    
    // 检查SGID位设置但无执行权限
    if (hasSGID() && !hasGroupExecute()) {
        audit << "[异常] SGID位已设置但所属组无执行权限\n";
        hasWarning = true;
    }
    
    // 检查Sticky位设置但无执行权限
    if (hasSticky() && !hasOtherExecute()) {
        audit << "[异常] Sticky位已设置但其他人无执行权限\n";
        hasWarning = true;
    }
    
    // 检查重要系统文件权限（示例）
    // 实际应用中可以扩展此部分
    
    if (!hasWarning) {
        audit << "[安全] 未发现明显的权限安全问题\n";
    }
    
    return audit.str();
}

// 权限检查方法实现
bool Permission::hasOwnerRead() const {
    return permissions & (READ << OWNER_OFFSET);
}

bool Permission::hasOwnerWrite() const {
    return permissions & (WRITE << OWNER_OFFSET);
}

bool Permission::hasOwnerExecute() const {
    return permissions & (EXECUTE << OWNER_OFFSET);
}

bool Permission::hasGroupRead() const {
    return permissions & (READ << GROUP_OFFSET);
}

bool Permission::hasGroupWrite() const {
    return permissions & (WRITE << GROUP_OFFSET);
}

bool Permission::hasGroupExecute() const {
    return permissions & (EXECUTE << GROUP_OFFSET);
}

bool Permission::hasOtherRead() const {
    return permissions & (READ << OTHER_OFFSET);
}

bool Permission::hasOtherWrite() const {
    return permissions & (WRITE << OTHER_OFFSET);
}

bool Permission::hasOtherExecute() const {
    return permissions & (EXECUTE << OTHER_OFFSET);
}

bool Permission::hasSUID() const {
    return permissions & SUID;
}

bool Permission::hasSGID() const {
    return permissions & SGID;
}

bool Permission::hasSticky() const {
    return permissions & STICKY;
}

// 权限设置方法实现
void Permission::setOwnerRead(bool enable) {
    if (enable) {
        permissions |= READ << OWNER_OFFSET;
    } else {
        permissions &= ~(READ << OWNER_OFFSET);
    }
}

void Permission::setOwnerWrite(bool enable) {
    if (enable) {
        permissions |= WRITE << OWNER_OFFSET;
    } else {
        permissions &= ~(WRITE << OWNER_OFFSET);
    }
}

void Permission::setOwnerExecute(bool enable) {
    if (enable) {
        permissions |= EXECUTE << OWNER_OFFSET;
    } else {
        permissions &= ~(EXECUTE << OWNER_OFFSET);
    }
}

void Permission::setGroupRead(bool enable) {
    if (enable) {
        permissions |= READ << GROUP_OFFSET;
    } else {
        permissions &= ~(READ << GROUP_OFFSET);
    }
}

void Permission::setGroupWrite(bool enable) {
    if (enable) {
        permissions |= WRITE << GROUP_OFFSET;
    } else {
        permissions &= ~(WRITE << GROUP_OFFSET);
    }
}

void Permission::setGroupExecute(bool enable) {
    if (enable) {
        permissions |= EXECUTE << GROUP_OFFSET;
    } else {
        permissions &= ~(EXECUTE << GROUP_OFFSET);
    }
}

void Permission::setOtherRead(bool enable) {
    if (enable) {
        permissions |= READ << OTHER_OFFSET;
    } else {
        permissions &= ~(READ << OTHER_OFFSET);
    }
}

void Permission::setOtherWrite(bool enable) {
    if (enable) {
        permissions |= WRITE << OTHER_OFFSET;
    } else {
        permissions &= ~(WRITE << OTHER_OFFSET);
    }
}

void Permission::setOtherExecute(bool enable) {
    if (enable) {
        permissions |= EXECUTE << OTHER_OFFSET;
    } else {
        permissions &= ~(EXECUTE << OTHER_OFFSET);
    }
}

void Permission::setSUID(bool enable) {
    if (enable) {
        permissions |= SUID;
    } else {
        permissions &= ~SUID;
    }
}

void Permission::setSGID(bool enable) {
    if (enable) {
        permissions |= SGID;
    } else {
        permissions &= ~SGID;
    }
}

void Permission::setSticky(bool enable) {
    if (enable) {
        permissions |= STICKY;
    } else {
        permissions &= ~STICKY;
    }
}