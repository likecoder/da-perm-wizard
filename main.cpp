#include <iostream>
#include <string>
#include "Permission.h"

void showHelp() {
    std::cout << "Linux文件权限转换与分析工具" << std::endl;
    std::cout << "用法：" << std::endl;
    std::cout << "  perm-wizard <权限值或文件路径>" << std::endl;
    std::cout << "  perm-wizard -h|--help" << std::endl;
    std::cout << std::endl;
    std::cout << "功能：" << std::endl;
    std::cout << "  1. 八进制数值与符号表示的相互转换" << std::endl;
    std::cout << "  2. 支持SUID、SGID和Sticky Bit特殊权限位" << std::endl;
    std::cout << "  3. 语义解释：将权限转换为自然语言描述" << std::endl;
    std::cout << "  4. 安全审计：检测高风险权限设置并发出警告" << std::endl;
    std::cout << "  5. 文件系统分析：直接读取文件的实际权限" << std::endl;
    std::cout << std::endl;
    std::cout << "示例：" << std::endl;
    std::cout << "  perm-wizard 755" << std::endl;
    std::cout << "  perm-wizard rwxr-xr-x" << std::endl;
    std::cout << "  perm-wizard /etc/passwd" << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        showHelp();
        return 1;
    }
    
    std::string input(argv[1]);
    
    // 检查是否需要显示帮助
    if (input == "-h" || input == "--help") {
        showHelp();
        return 0;
    }
    
    Permission perm;
    
    // 尝试将输入解析为八进制数值
    try {
        size_t pos;
        int octalValue = std::stoi(input, &pos, 8);
        
        // 如果整个字符串都被解析为八进制数值
        if (pos == input.length()) {
            perm = Permission(octalValue);
            std::cout << "输入被解析为八进制权限值" << std::endl;
        } else {
            // 不是有效的八进制数值，尝试解析为符号字符串
            perm = Permission(input);
            std::cout << "输入被解析为符号权限字符串" << std::endl;
        }
    } catch (const std::invalid_argument& e) {
        // 不是有效的整数，尝试解析为符号字符串
        perm = Permission(input);
        std::cout << "输入被解析为符号权限字符串" << std::endl;
    } catch (const std::out_of_range& e) {
        // 数值超出范围
        std::cerr << "错误：权限数值超出范围" << std::endl;
        return 1;
    }
    
    // 尝试将输入视为文件路径
    if (perm.toOctal() == 0) {
        if (perm.fromFile(input)) {
            std::cout << "输入被解析为文件路径" << std::endl;
        } else {
            std::cerr << "错误：无法解析输入为权限值或文件路径" << std::endl;
            return 1;
        }
    }
    
    // 显示权限信息
    std::cout << std::endl;
    std::cout << "权限信息：" << std::endl;
    std::cout << "  八进制数值：0" << std::oct << perm.toOctal() << std::dec << std::endl;
    std::cout << "  符号表示：" << perm.toSymbolic() << std::endl;
    std::cout << std::endl;
    
    // 显示语义解释
    std::cout << "语义解释：" << std::endl;
    std::cout << perm.getSemanticExplanation() << std::endl;
    
    // 显示安全审计
    std::cout << "安全审计：" << std::endl;
    std::cout << perm.getSecurityAudit() << std::endl;
    
    return 0;
}