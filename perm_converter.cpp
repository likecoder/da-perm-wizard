#include <iostream>
#include <string>
#include <vector>
#include <stdexcept>
#include <sstream>
#include <algorithm>
#include <stdint.h>

using namespace std;

class Permissions {
private:
    uint16_t mode;

    enum Mask {
        OWNER_READ = 00400,
        OWNER_WRITE = 00200,
        OWNER_EXEC = 00100,
        GROUP_READ = 00040,
        GROUP_WRITE = 00020,
        GROUP_EXEC = 00010,
        OTHER_READ = 00004,
        OTHER_WRITE = 00002,
        OTHER_EXEC = 00001,
        
        SUID = 04000,
        SGID = 02000,
        STICKY = 01000,
        
        BASIC_MASK = 00777,
        SPECIAL_MASK = 07000
    };

public:
    Permissions() : mode(0) {}
    Permissions(uint16_t mode) : mode(mode) {}
    
    static Permissions fromOctalString(const string& octalStr) {
        if (octalStr.empty()) {
            throw invalid_argument("Octal string cannot be empty");
        }
        
        for (char c : octalStr) {
            if (c < '0' || c > '7') {
                throw invalid_argument("Invalid octal character: " + string(1, c));
            }
        }
        
        uint16_t mode = 0;
        try {
            mode = static_cast<uint16_t>(stoi(octalStr, nullptr, 8));
        } catch (const out_of_range&) {
            throw invalid_argument("Octal value out of range");
        }
        
        if (mode > 07777) {
            throw invalid_argument("Octal value exceeds maximum (07777)");
        }
        
        return Permissions(mode);
    }
    
    static Permissions fromSymbolicString(const string& symbolicStr) {
        if (symbolicStr.length() != 9 && symbolicStr.length() != 10) {
            throw invalid_argument("Symbolic string must be 9 or 10 characters long");
        }
        
        Permissions perm;
        
        if (symbolicStr.length() == 10) {
            char special = symbolicStr[0];
            if (special == 's' || special == 'S') {
                perm.setSUID(true);
                if (special == 's') {
                    perm.setOwnerExec(true);
                }
            } else if (special != '-') {
                throw invalid_argument("Invalid special permission character: " + string(1, special));
            }
        }
        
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
        
        if (ownerRead == 'r') perm.setOwnerRead(true);
        else if (ownerRead != '-') throw invalid_argument("Invalid owner read permission: " + string(1, ownerRead));
        
        if (ownerWrite == 'w') perm.setOwnerWrite(true);
        else if (ownerWrite != '-') throw invalid_argument("Invalid owner write permission: " + string(1, ownerWrite));
        
        if (ownerExec == 'x' || ownerExec == 's') perm.setOwnerExec(true);
        else if (ownerExec != '-') throw invalid_argument("Invalid owner exec permission: " + string(1, ownerExec));
        
        if (groupRead == 'r') perm.setGroupRead(true);
        else if (groupRead != '-') throw invalid_argument("Invalid group read permission: " + string(1, groupRead));
        
        if (groupWrite == 'w') perm.setGroupWrite(true);
        else if (groupWrite != '-') throw invalid_argument("Invalid group write permission: " + string(1, groupWrite));
        
        if (groupExec == 'x' || groupExec == 's') perm.setGroupExec(true);
        else if (groupExec != '-') throw invalid_argument("Invalid group exec permission: " + string(1, groupExec));
        
        if (otherRead == 'r') perm.setOtherRead(true);
        else if (otherRead != '-') throw invalid_argument("Invalid other read permission: " + string(1, otherRead));
        
        if (otherWrite == 'w') perm.setOtherWrite(true);
        else if (otherWrite != '-') throw invalid_argument("Invalid other write permission: " + string(1, otherWrite));
        
        if (otherExec == 'x' || otherExec == 't') perm.setOtherExec(true);
        else if (otherExec != '-') throw invalid_argument("Invalid other exec permission: " + string(1, otherExec));
        
        if (groupExec == 's') perm.setSGID(true);
        if (otherExec == 't') perm.setSticky(true);
        
        return perm;
    }
    
    string toOctalString() const {
        ostringstream oss;
        oss << oct << mode;
        return oss.str();
    }
    
    string toSymbolicString() const {
        string result(10, '-');
        
        if (hasSUID()) {
            result[0] = hasOwnerExec() ? 's' : 'S';
        }
        
        if (hasOwnerRead()) result[1] = 'r';
        if (hasOwnerWrite()) result[2] = 'w';
        if (hasOwnerExec()) result[3] = 'x';
        
        if (hasGroupRead()) result[4] = 'r';
        if (hasGroupWrite()) result[5] = 'w';
        if (hasGroupExec()) {
            result[6] = hasSGID() ? 's' : 'x';
        } else if (hasSGID()) {
            result[6] = 'S';
        }
        
        if (hasOtherRead()) result[7] = 'r';
        if (hasOtherWrite()) result[8] = 'w';
        if (hasOtherExec()) {
            result[9] = hasSticky() ? 't' : 'x';
        } else if (hasSticky()) {
            result[9] = 'T';
        }
        
        if (result[0] == '-') {
            result = result.substr(1);
        }
        
        return result;
    }
    
    uint16_t getMode() const {
        return mode;
    }
    
    bool hasOwnerRead() const { return (mode & OWNER_READ) != 0; }
    bool hasOwnerWrite() const { return (mode & OWNER_WRITE) != 0; }
    bool hasOwnerExec() const { return (mode & OWNER_EXEC) != 0; }
    bool hasGroupRead() const { return (mode & GROUP_READ) != 0; }
    bool hasGroupWrite() const { return (mode & GROUP_WRITE) != 0; }
    bool hasGroupExec() const { return (mode & GROUP_EXEC) != 0; }
    bool hasOtherRead() const { return (mode & OTHER_READ) != 0; }
    bool hasOtherWrite() const { return (mode & OTHER_WRITE) != 0; }
    bool hasOtherExec() const { return (mode & OTHER_EXEC) != 0; }
    bool hasSUID() const { return (mode & SUID) != 0; }
    bool hasSGID() const { return (mode & SGID) != 0; }
    bool hasSticky() const { return (mode & STICKY) != 0; }
    
    void setOwnerRead(bool value) { mode = value ? (mode | OWNER_READ) : (mode & ~OWNER_READ); }
    void setOwnerWrite(bool value) { mode = value ? (mode | OWNER_WRITE) : (mode & ~OWNER_WRITE); }
    void setOwnerExec(bool value) { mode = value ? (mode | OWNER_EXEC) : (mode & ~OWNER_EXEC); }
    void setGroupRead(bool value) { mode = value ? (mode | GROUP_READ) : (mode & ~GROUP_READ); }
    void setGroupWrite(bool value) { mode = value ? (mode | GROUP_WRITE) : (mode & ~GROUP_WRITE); }
    void setGroupExec(bool value) { mode = value ? (mode | GROUP_EXEC) : (mode & ~GROUP_EXEC); }
    void setOtherRead(bool value) { mode = value ? (mode | OTHER_READ) : (mode & ~OTHER_READ); }
    void setOtherWrite(bool value) { mode = value ? (mode | OTHER_WRITE) : (mode & ~OTHER_WRITE); }
    void setOtherExec(bool value) { mode = value ? (mode | OTHER_EXEC) : (mode & ~OTHER_EXEC); }
    void setSUID(bool value) { mode = value ? (mode | SUID) : (mode & ~SUID); }
    void setSGID(bool value) { mode = value ? (mode | SGID) : (mode & ~SGID); }
    void setSticky(bool value) { mode = value ? (mode | STICKY) : (mode & ~STICKY); }
    
    string getDescription() const {
        ostringstream oss;
        
        oss << "权限分析结果:\n";
        oss << "八进制表示: 0" << toOctalString() << "\n";
        oss << "符号表示: " << toSymbolicString() << "\n";
        oss << "\n权限详情:\n";
        
        oss << "所有者权限: ";
        if (hasOwnerRead()) oss << "读(r) ";
        if (hasOwnerWrite()) oss << "写(w) ";
        if (hasOwnerExec()) oss << "执行(x) ";
        if (hasSUID()) oss << "SUID(s) ";
        oss << "\n";
        
        oss << "所属组权限: ";
        if (hasGroupRead()) oss << "读(r) ";
        if (hasGroupWrite()) oss << "写(w) ";
        if (hasGroupExec()) oss << "执行(x) ";
        if (hasSGID()) oss << "SGID(s) ";
        oss << "\n";
        
        oss << "其他用户权限: ";
        if (hasOtherRead()) oss << "读(r) ";
        if (hasOtherWrite()) oss << "写(w) ";
        if (hasOtherExec()) oss << "执行(x) ";
        if (hasSticky()) oss << "粘滞位(t) ";
        oss << "\n";
        
        return oss.str();
    }
    
    vector<string> checkSecurity() const {
        vector<string> warnings;
        
        if ((mode & BASIC_MASK) == 0777) {
            warnings.push_back("警告: 文件权限为全开放(0777)，所有用户都有读写执行权限，存在严重安全风险!");
        }
        
        if (hasOtherWrite()) {
            warnings.push_back("警告: 其他用户拥有写权限，任何用户都可以修改该文件!");
        }
        
        if (hasSUID()) {
            if (hasOwnerExec()) {
                warnings.push_back("警告: 文件设置了SUID权限，以所有者身份执行，可能存在权限提升风险!");
            } else {
                warnings.push_back("警告: 文件设置了SUID但无执行权限，这是不常见的配置!");
            }
        }
        
        if (hasSGID()) {
            if (hasGroupExec()) {
                warnings.push_back("注意: 文件设置了SGID权限，以所属组身份执行!");
            }
        }
        
        if (hasSticky()) {
            if (!hasOtherExec()) {
                warnings.push_back("注意: 文件设置了粘滞位但无其他用户执行权限!");
            }
        }
        
        if (hasOtherExec() && !hasOtherRead()) {
            warnings.push_back("注意: 其他用户有执行权限但无读权限，可能是二进制程序!");
        }
        
        return warnings;
    }
};

void printHelp() {
    cout << "Linux文件权限转换与分析工具\n";
    cout << "用法: ./perm_converter [选项] [参数]\n\n";
    cout << "选项:\n";
    cout << "  -h, --help                显示此帮助信息\n";
    cout << "  -o, --octal <八进制数>    将八进制权限转换为符号表示\n";
    cout << "  -s, --symbolic <符号串>   将符号权限转换为八进制表示\n";
    cout << "  -a, --analyze <权限值>    详细分析权限值（八进制或符号）\n";
    cout << "\n示例:\n";
    cout << "  ./perm_converter -o 755\n";
    cout << "  ./perm_converter -s rwxr-xr-x\n";
    cout << "  ./perm_converter -a 644\n";
    cout << "  ./perm_converter -a rw-r--r--\n";
}

void analyzePermissions(const Permissions& perm) {
    cout << perm.getDescription() << endl;
    
    vector<string> warnings = perm.checkSecurity();
    if (!warnings.empty()) {
        cout << "\n安全审计结果:\n";
        for (const string& warning : warnings) {
            cout << "  " << warning << endl;
        }
    } else {
        cout << "\n安全审计结果: 未发现明显安全风险。\n";
    }
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printHelp();
        return 1;
    }
    
    string option = argv[1];
    
    try {
        if (option == "-h" || option == "--help") {
            printHelp();
        } else if (option == "-o" || option == "--octal") {
            if (argc != 3) {
                cerr << "错误: -o选项需要一个八进制参数\n";
                return 1;
            }
            
            string octalStr = argv[2];
            Permissions perm = Permissions::fromOctalString(octalStr);
            cout << "八进制 " << octalStr << " 转换为符号表示: " << perm.toSymbolicString() << endl;
        } else if (option == "-s" || option == "--symbolic") {
            if (argc != 3) {
                cerr << "错误: -s选项需要一个符号参数\n";
                return 1;
            }
            
            string symbolicStr = argv[2];
            Permissions perm = Permissions::fromSymbolicString(symbolicStr);
            cout << "符号 " << symbolicStr << " 转换为八进制表示: 0" << perm.toOctalString() << endl;
        } else if (option == "-a" || option == "--analyze") {
            if (argc != 3) {
                cerr << "错误: -a选项需要一个权限参数\n";
                return 1;
            }
            
            string permStr = argv[2];
            Permissions perm;
            
            try {
                perm = Permissions::fromOctalString(permStr);
            } catch (const invalid_argument&) {
                try {
                    perm = Permissions::fromSymbolicString(permStr);
                } catch (const invalid_argument& e) {
                    cerr << "错误: 无法解析权限字符串 '" << permStr << "': " << e.what() << endl;
                    return 1;
                }
            }
            
            cout << "权限分析结果: " << permStr << "\n";
            cout << "=====================================\n";
            analyzePermissions(perm);
        } else {
            cerr << "错误: 未知选项 '" << option << "'\n";
            printHelp();
            return 1;
        }
    } catch (const invalid_argument& e) {
        cerr << "错误: " << e.what() << endl;
        return 1;
    } catch (const exception& e) {
        cerr << "发生未知错误: " << e.what() << endl;
        return 1;
    }
    
    return 0;
}