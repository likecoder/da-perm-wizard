#include "FileAnalyzer.h"
#include <stdexcept>
#include <sstream>
#include <ctime>

FileAnalyzer::FileAnalyzer(const std::string& path) : filePath(path) {
    // 初始化stat结构体
    memset(&fileStat, 0, sizeof(fileStat));
}

bool FileAnalyzer::analyze() {
    if (stat(filePath.c_str(), &fileStat) == -1) {
        return false;
    }
    return true;
}

Permissions FileAnalyzer::getPermissions() const {
    return Permissions(static_cast<uint16_t>(fileStat.st_mode & 07777));
}

std::string FileAnalyzer::getFileType() const {
    if (S_ISREG(fileStat.st_mode)) return "普通文件";
    if (S_ISDIR(fileStat.st_mode)) return "目录";
    if (S_ISCHR(fileStat.st_mode)) return "字符设备";
    if (S_ISBLK(fileStat.st_mode)) return "块设备";
    if (S_ISFIFO(fileStat.st_mode)) return "FIFO管道";
    if (S_ISLNK(fileStat.st_mode)) return "符号链接";
    if (S_ISSOCK(fileStat.st_mode)) return "套接字";
    return "未知类型";
}

off_t FileAnalyzer::getFileSize() const {
    return fileStat.st_size;
}

time_t FileAnalyzer::getLastModifiedTime() const {
    return fileStat.st_mtime;
}

uid_t FileAnalyzer::getOwnerUID() const {
    return fileStat.st_uid;
}

gid_t FileAnalyzer::getGroupGID() const {
    return fileStat.st_gid;
}

std::string FileAnalyzer::getDetails() const {
    std::ostringstream oss;
    
    // 文件类型
    oss << "文件类型: " << getFileType() << "\n";
    
    // 文件大小
    oss << "文件大小: " << getFileSize() << " 字节\n";
    
    // 所有者信息
    struct passwd* pw = getpwuid(getOwnerUID());
    if (pw) {
        oss << "所有者: " << pw->pw_name << " (UID: " << getOwnerUID() << ")\n";
    } else {
        oss << "所有者: UID " << getOwnerUID() << " (无法解析用户名)\n";
    }
    
    // 组信息
    struct group* gr = getgrgid(getGroupGID());
    if (gr) {
        oss << "所属组: " << gr->gr_name << " (GID: " << getGroupGID() << ")\n";
    } else {
        oss << "所属组: GID " << getGroupGID() << " (无法解析组名)\n";
    }
    
    // 最后修改时间
    char timeStr[26];
    ctime_r(&fileStat.st_mtime, timeStr);
    timeStr[24] = '\0'; // 去掉换行符
    oss << "最后修改时间: " << timeStr << "\n";
    
    return oss.str();
}