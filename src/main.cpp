#include <iostream>
#include <string>
#include <sstream>
#include "Permission.h"

using namespace std;

void printHelp() {
    cout << "Linux文件权限转换与分析工具\n";
    cout << "用法:\n";
    cout << "  perm-wizard [选项] [参数]\n";
    cout << "\n";
    cout << "选项:\n";
    cout << "  -h, --help              显示此帮助信息\n";
    cout << "  -o, --octal <数值>      将八进制权限转换为符号格式\n";
    cout << "  -s, --symbolic <字符串> 将符号权限转换为八进制格式\n";
    cout << "  -f, --file <路径>       分析指定文件的权限\n";
    cout << "  -a, --audit <权限>      对指定权限进行安全审计\n";
    cout << "\n";
    cout << "示例:\n";
    cout << "  perm-wizard -o 755      将八进制755转换为符号格式\n";
    cout << "  perm-wizard -s rwxr-xr-x 将符号格式转换为八进制\n";
    cout << "  perm-wizard -f /etc/passwd 分析/etc/passwd文件的权限\n";
    cout << "  perm-wizard -a 777      对权限777进行安全审计\n";
    cout << "\n";
    cout << "权限格式说明:\n";
    cout << "  八进制格式: 1-4位数字，范围0-07777\n";
    cout << "  符号格式: 10个字符，如-rwxr-xr-x\n";
    cout << "\n";
    cout << "特殊权限位:\n";
    cout << "  SUID (4xxx): 执行文件时以所有者身份运行\n";
    cout << "  SGID (2xxx): 执行文件时以所属组身份运行\n";
    cout << "  Sticky Bit (1xxx): 防止删除非所有者的文件\n";
    cout << endl;
}

void convertOctalToSymbolic(const string& octalStr) {
    try {
        Permission perm(octalStr);
        cout << "八进制权限: 0" << oct << perm.toOctal() << endl;
        cout << "符号权限: " << perm.toSymbolic() << endl;
        cout << "权限描述:\n" << perm.getDescription() << endl;
        cout << "安全审计:\n" << perm.performSecurityAudit() << endl;
    } catch (const invalid_argument& e) {
        cerr << "错误: " << e.what() << endl;
        cerr << "请输入有效的八进制权限（0-07777）" << endl;
    }
}

void convertSymbolicToOctal(const string& symbolicStr) {
    try {
        Permission perm(symbolicStr);
        cout << "符号权限: " << symbolicStr << endl;
        cout << "八进制权限: 0" << oct << perm.toOctal() << endl;
        cout << "权限描述:\n" << perm.getDescription() << endl;
        cout << "安全审计:\n" << perm.performSecurityAudit() << endl;
    } catch (const invalid_argument& e) {
        cerr << "错误: " << e.what() << endl;
        cerr << "请输入有效的符号权限（如-rwxr-xr-x）" << endl;
    }
}

void analyzeFilePermissions(const string& filePath) {
    Permission perm;
    if (perm.fromFile(filePath)) {
        cout << "文件: " << filePath << endl;
        cout << "八进制权限: 0" << oct << perm.toOctal() << endl;
        cout << "符号权限: " << perm.toSymbolic() << endl;
        cout << "权限描述:\n" << perm.getDescription() << endl;
        cout << "安全审计:\n" << perm.performSecurityAudit() << endl;
    } else {
        cerr << "错误: 无法读取文件\"" << filePath << "\"的权限" << endl;
        cerr << "请检查文件路径是否正确或是否有足够的权限" << endl;
    }
}

void performSecurityAudit(const string& permissionStr) {
    try {
        Permission perm(permissionStr);
        cout << "权限: " << permissionStr << endl;
        cout << "符号格式: " << perm.toSymbolic() << endl;
        cout << "八进制格式: 0" << oct << perm.toOctal() << endl;
        cout << "\n安全审计结果:\n" << perm.performSecurityAudit() << endl;
    } catch (const invalid_argument& e) {
        cerr << "错误: " << e.what() << endl;
        cerr << "请输入有效的权限（八进制或符号格式）" << endl;
    }
}

int main(int argc, char* argv[]) {
    if (argc == 1 || (argc == 2 && (string(argv[1]) == "-h" || string(argv[1]) == "--help"))) {
        printHelp();
        return 0;
    }
    
    string option = argv[1];
    
    if (argc != 3) {
        cerr << "错误: 选项需要参数" << endl;
        cerr << "使用-h或--help查看帮助信息" << endl;
        return 1;
    }
    
    string argument = argv[2];
    
    if (option == "-o" || option == "--octal") {
        convertOctalToSymbolic(argument);
    } else if (option == "-s" || option == "--symbolic") {
        convertSymbolicToOctal(argument);
    } else if (option == "-f" || option == "--file") {
        analyzeFilePermissions(argument);
    } else if (option == "-a" || option == "--audit") {
        performSecurityAudit(argument);
    } else {
        cerr << "错误: 未知选项\"" << option << "\"" << endl;
        cerr << "使用-h或--help查看帮助信息" << endl;
        return 1;
    }
    
    return 0;
}