#include <iostream>
#include <string>
#include <vector>
#include <stdexcept>
#include "Permissions.h"
#include "FileAnalyzer.h"

using namespace std;

void printHelp() {
    cout << "Linux文件权限转换与分析工具\n";
    cout << "用法: ./perm-wizard [选项] [参数]\n\n";
    cout << "选项:\n";
    cout << "  -h, --help                显示此帮助信息\n";
    cout << "  -o, --octal <八进制数>    将八进制权限转换为符号表示\n";
    cout << "  -s, --symbolic <符号串>   将符号权限转换为八进制表示\n";
    cout << "  -f, --file <文件路径>     分析指定文件的权限\n";
    cout << "  -a, --analyze <权限值>    详细分析权限值（八进制或符号）\n";
    cout << "\n示例:\n";
    cout << "  ./perm-wizard -o 755\n";
    cout << "  ./perm-wizard -s rwxr-xr-x\n";
    cout << "  ./perm-wizard -f /etc/passwd\n";
    cout << "  ./perm-wizard -a 644\n";
    cout << "  ./perm-wizard -a rw-r--r--\n";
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
        } else if (option == "-f" || option == "--file") {
            if (argc != 3) {
                cerr << "错误: -f选项需要一个文件路径参数\n";
                return 1;
            }
            
            string filePath = argv[2];
            FileAnalyzer analyzer(filePath);
            
            if (!analyzer.analyze()) {
                cerr << "错误: 无法访问文件 '" << filePath << "'\n";
                return 1;
            }
            
            cout << "文件分析结果: " << filePath << "\n";
            cout << "=====================================\n";
            cout << analyzer.getDetails() << endl;
            
            Permissions perm = analyzer.getPermissions();
            analyzePermissions(perm);
        } else if (option == "-a" || option == "--analyze") {
            if (argc != 3) {
                cerr << "错误: -a选项需要一个权限参数\n";
                return 1;
            }
            
            string permStr = argv[2];
            Permissions perm;
            
            // 尝试解析为八进制
            try {
                perm = Permissions::fromOctalString(permStr);
            } catch (const invalid_argument&) {
                // 尝试解析为符号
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