#include "Permissions.h"
#include <stdexcept>
#include <sstream>
#include <algorithm>

Permissions::Permissions() : mode(0) {}

Permissions::Permissions(uint16_t mode) : mode(mode) {}

Permissions Permissions::fromOctalString(const std::string& octalStr) {
    // 检查输入是否为空
    if (octalStr.empty()) {
        throw std::invalid_argument("Octal string cannot be empty");
    }
    
    // 检查是否为有效的八进制数字
    for (char c : octalStr) {
        if (c < '0' || c > '7') {
            throw std::invalid_argument("Invalid octal character: " + std::string(1, c));
        }
    }
    
    // 转换为数值
    uint16_t mode = 0;
    try {
        mode = static_cast<uint16_t>(std::stoi(octalStr, nullptr, 8));
    } catch (const std::out_of_range&) {
        throw std::invalid_argument("Octal value out of range");
    }
    
    // 检查是否在有效范围内
    if (mode > 07777) {
        throw std::invalid_argument("Octal value exceeds maximum (07777)");
    }
    
    return Permissions(mode);
}

Permissions Permissions::fromSymbolicString(const std::string& symbolicStr) {
    // 检查输入长度
    if (symbolicStr.length() != 9 && symbolicStr.length() != 10) {
        throw std::invalid_argument("Symbolic string must be 9 or 10 characters long");
    }
    
    Permissions perm;
    
    // 处理特殊权限位（如果有）
    if (symbolicStr.length() == 10) {
        char special = symbolicStr[0];
        if (special == 's' || special == 'S') {
            perm.setSUID(true);
            if (special == 's') {
                perm.setOwnerExec(true);
            }
        } else if (special != '-') {
            throw std::invalid_argument("Invalid special permission character: " + std::string(1, special));
        }
    }
    
    // 处理所有者权限
    size_t start = (symbolicStr.length() == 10) ? 1 : 0;
    
    char ownerRead = symbolicStr[start];
    char ownerWrite = symbolicStr[start + 1];
    char ownerExec = symbolicStr[start + 2];
    
    char groupRead = symbolicStr[start + 3];
    char groupWrite = symbolicStr[start + 4];
    char groupExec = symbolicStr[start + 5];
    
    char otherRead = symbolicStr[start + 6];
    char otherWrite = symbolicStr[start + 7];
    char otherExec = symbolicStr[start + 8];
    
    // 设置所有者权限
    if (ownerRead == 'r') perm.setOwnerRead(true);
    else if (ownerRead != '-') throw std::invalid_argument("Invalid owner read permission: " + std::string(1, ownerRead));
    
    if (ownerWrite == 'w') perm.setOwnerWrite(true);
    else if (ownerWrite != '-') throw std::invalid_argument("Invalid owner write permission: " + std::string(1, ownerWrite));
    
    if (ownerExec == 'x' || ownerExec == 's') perm.setOwnerExec(true);
    else if (ownerExec != '-') throw std::invalid_argument("Invalid owner exec permission: " + std::string(1, ownerExec));
    
    // 设置组权限
    if (groupRead == 'r') perm.setGroupRead(true);
    else if (groupRead != '-') throw std::invalid_argument("Invalid group read permission: " + std::string(1, groupRead));
    
    if (groupWrite == 'w') perm.setGroupWrite(true);
    else if (groupWrite != '-') throw std::invalid_argument("Invalid group write permission: " + std::string(1, groupWrite));
    
    if (groupExec == 'x' || groupExec == 's') perm.setGroupExec(true);
    else if (groupExec != '-') throw std::invalid_argument("Invalid group exec permission: " + std::string(1, groupExec));
    
    // 设置其他用户权限
    if (otherRead == 'r') perm.setOtherRead(true);
    else if (otherRead != '-') throw std::invalid_argument("Invalid other read permission: " + std::string(1, otherRead));
    
    if (otherWrite == 'w') perm.setOtherWrite(true);
    else if (otherWrite != '-') throw std::invalid_argument("Invalid other write permission: " + std::string(1, otherWrite));
    
    if (otherExec == 'x' || otherExec == 't') perm.setOtherExec(true);
    else if (otherExec != '-') throw std::invalid_argument("Invalid other exec permission: " + std::string(1, otherExec));
    
    // 处理SGID和Sticky位
    if (groupExec == 's') perm.setSGID(true);
    if (otherExec == 't') perm.setSticky(true);
    
    return perm;
}

std::string Permissions::toOctalString() const {
    std::ostringstream oss;
    oss << std::oct << mode;
    return oss.str();
}

std::string Permissions::toSymbolicString() const {
    std::string result(10, '-');
    
    // 处理特殊权限位
    if (hasSUID()) {
        result[0] = hasOwnerExec() ? 's' : 'S';
    }
    
    // 处理所有者权限
    if (hasOwnerRead()) result[1] = 'r';
    if (hasOwnerWrite()) result[2] = 'w';
    if (hasOwnerExec()) result[3] = 'x';
    
    // 处理组权限
    if (hasGroupRead()) result[4] = 'r';
    if (hasGroupWrite()) result[5] = 'w';
    if (hasGroupExec()) {
        result[6] = hasSGID() ? 's' : 'x';
    } else if (hasSGID()) {
        result[6] = 'S';
    }
    
    // 处理其他用户权限
    if (hasOtherRead()) result[7] = 'r';
    if (hasOtherWrite()) result[8] = 'w';
    if (hasOtherExec()) {
        result[9] = hasSticky() ? 't' : 'x';
    } else if (hasSticky()) {
        result[9] = 'T';
    }
    
    // 如果没有特殊权限，去掉第一个字符
    if (result[0] == '-') {
        result = result.substr(1);
    }
    
    return result;
}

uint16_t Permissions::getMode() const {
    return mode;
}

bool Permissions::hasOwnerRead() const { return (mode & OWNER_READ) != 0; }
bool Permissions::hasOwnerWrite() const { return (mode & OWNER_WRITE) != 0; }
bool Permissions::hasOwnerExec() const { return (mode & OWNER_EXEC) != 0; }
bool Permissions::hasGroupRead() const { return (mode & GROUP_READ) != 0; }
bool Permissions::hasGroupWrite() const { return (mode & GROUP_WRITE) != 0; }
bool Permissions::hasGroupExec() const { return (mode & GROUP_EXEC) != 0; }
bool Permissions::hasOtherRead() const { return (mode & OTHER_READ) != 0; }
bool Permissions::hasOtherWrite() const { return (mode & OTHER_WRITE) != 0; }
bool Permissions::hasOtherExec() const { return (mode & OTHER_EXEC) != 0; }
bool Permissions::hasSUID() const { return (mode & SUID) != 0; }
bool Permissions::hasSGID() const { return (mode & SGID) != 0; }
bool Permissions::hasSticky() const { return (mode & STICKY) != 0; }

void Permissions::setOwnerRead(bool value) { mode = value ? (mode | OWNER_READ) : (mode & ~OWNER_READ); }
void Permissions::setOwnerWrite(bool value) { mode = value ? (mode | OWNER_WRITE) : (mode & ~OWNER_WRITE); }
void Permissions::setOwnerExec(bool value) { mode = value ? (mode | OWNER_EXEC) : (mode & ~OWNER_EXEC); }
void Permissions::setGroupRead(bool value) { mode = value ? (mode | GROUP_READ) : (mode & ~GROUP_READ); }
void Permissions::setGroupWrite(bool value) { mode = value ? (mode | GROUP_WRITE) : (mode & ~GROUP_WRITE); }
void Permissions::setGroupExec(bool value) { mode = value ? (mode | GROUP_EXEC) : (mode & ~GROUP_EXEC); }
void Permissions::setOtherRead(bool value) { mode = value ? (mode | OTHER_READ) : (mode & ~OTHER_READ); }
void Permissions::setOtherWrite(bool value) { mode = value ? (mode | OTHER_WRITE) : (mode & ~OTHER_WRITE); }
void Permissions::setOtherExec(bool value) { mode = value ? (mode | OTHER_EXEC) : (mode & ~OTHER_EXEC); }
void Permissions::setSUID(bool value) { mode = value ? (mode | SUID) : (mode & ~SUID); }
void Permissions::setSGID(bool value) { mode = value ? (mode | SGID) : (mode & ~SGID); }
void Permissions::setSticky(bool value) { mode = value ? (mode | STICKY) : (mode & ~STICKY); }

std::string Permissions::getDescription() const {
    std::ostringstream oss;
    
    oss << "权限分析结果:\n";
    oss << "八进制表示: 0" << toOctalString() << "\n";
    oss << "符号表示: " << toSymbolicString() << "\n";
    oss << "\n权限详情:\n";
    
    // 所有者权限
    oss << "所有者权限: ";
    if (hasOwnerRead()) oss << "读(r) ";
    if (hasOwnerWrite()) oss << "写(w) ";
    if (hasOwnerExec()) oss << "执行(x) ";
    if (hasSUID()) oss << "SUID(s) ";
    oss << "\n";
    
    // 组权限
    oss << "所属组权限: ";
    if (hasGroupRead()) oss << "读(r) ";
    if (hasGroupWrite()) oss << "写(w) ";
    if (hasGroupExec()) oss << "执行(x) ";
    if (hasSGID()) oss << "SGID(s) ";
    oss << "\n";
    
    // 其他用户权限
    oss << "其他用户权限: ";
    if (hasOtherRead()) oss << "读(r) ";
    if (hasOtherWrite()) oss << "写(w) ";
    if (hasOtherExec()) oss << "执行(x) ";
    if (hasSticky()) oss << "粘滞位(t) ";
    oss << "\n";
    
    return oss.str();
}

std::vector<std::string> Permissions::checkSecurity() const {
    std::vector<std::string> warnings;
    
    // 检查全开放权限 (0777)
    if ((mode & BASIC_MASK) == 0777) {
        warnings.push_back("警告: 文件权限为全开放(0777)，所有用户都有读写执行权限，存在严重安全风险!");
    }
    
    // 检查其他用户有写权限
    if (hasOtherWrite()) {
        warnings.push_back("警告: 其他用户拥有写权限，任何用户都可以修改该文件!");
    }
    
    // 检查SUID权限
    if (hasSUID()) {
        if (hasOwnerExec()) {
            warnings.push_back("警告: 文件设置了SUID权限，以所有者身份执行，可能存在权限提升风险!");
        } else {
            warnings.push_back("警告: 文件设置了SUID但无执行权限，这是不常见的配置!");
        }
    }
    
    // 检查SGID权限
    if (hasSGID()) {
        if (hasGroupExec()) {
            warnings.push_back("注意: 文件设置了SGID权限，以所属组身份执行!");
        }
    }
    
    // 检查粘滞位
    if (hasSticky()) {
        if (!hasOtherExec()) {
            warnings.push_back("注意: 文件设置了粘滞位但无其他用户执行权限!");
        }
    }
    
    // 检查其他用户有执行权限但无读权限
    if (hasOtherExec() && !hasOtherRead()) {
        warnings.push_back("注意: 其他用户有执行权限但无读权限，可能是二进制程序!");
    }
    
    return warnings;
}