#ifndef FILEANALYZER_H
#define FILEANALYZER_H

#include "Permissions.h"
#include <string>
#include <sys/stat.h>
#include <sys/types.h>

// 跨平台支持
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <pwd.h>
#include <grp.h>
#endif

class FileAnalyzer {
private:
    std::string filePath;
    struct stat fileStat;
    
public:
    // 构造函数
    FileAnalyzer(const std::string& path);
    
    // 分析文件
    bool analyze();
    
    // 获取权限对象
    Permissions getPermissions() const;
    
    // 获取文件类型
    std::string getFileType() const;
    
    // 获取文件大小
    off_t getFileSize() const;
    
    // 获取最后修改时间
    time_t getLastModifiedTime() const;
    
    // 获取所有者ID
    uid_t getOwnerUID() const;
    
    // 获取组ID
    gid_t getGroupGID() const;
    
    // 获取详细信息字符串
    std::string getDetails() const;
};

#endif // FILEANALYZER_H