#include <gtest/gtest.h>
#include "Permission.h"

using namespace std;

// 测试默认构造函数
TEST(PermissionTest, DefaultConstructor) {
    Permission perm;
    EXPECT_EQ(perm.toOctal(), 0);
    EXPECT_EQ(perm.toSymbolic(), "----------");
}

// 测试八进制构造函数
TEST(PermissionTest, OctalConstructor) {
    Permission perm(0755);
    EXPECT_EQ(perm.toOctal(), 0755);
    EXPECT_EQ(perm.toSymbolic(), "-rwxr-xr-x");
}

// 测试符号构造函数
TEST(PermissionTest, SymbolicConstructor) {
    Permission perm("-rwxr-xr-x");
    EXPECT_EQ(perm.toOctal(), 0755);
    EXPECT_EQ(perm.toSymbolic(), "-rwxr-xr-x");
}

// 测试特殊权限位
TEST(PermissionTest, SpecialPermissions) {
    // 测试SUID
    Permission perm1(04755);
    EXPECT_EQ(perm1.toOctal(), 04755);
    EXPECT_EQ(perm1.toSymbolic(), "-rwsr-xr-x");
    EXPECT_TRUE(perm1.hasSUID());
    
    // 测试SGID
    Permission perm2(02755);
    EXPECT_EQ(perm2.toOctal(), 02755);
    EXPECT_EQ(perm2.toSymbolic(), "-rwxr-sr-x");
    EXPECT_TRUE(perm2.hasSGID());
    
    // 测试Sticky Bit
    Permission perm3(01755);
    EXPECT_EQ(perm3.toOctal(), 01755);
    EXPECT_EQ(perm3.toSymbolic(), "-rwxr-xr-t");
    EXPECT_TRUE(perm3.hasSticky());
    
    // 测试组合特殊权限
    Permission perm4(07755);
    EXPECT_EQ(perm4.toOctal(), 07755);
    EXPECT_EQ(perm4.toSymbolic(), "-rwsr-sr-t");
    EXPECT_TRUE(perm4.hasSUID());
    EXPECT_TRUE(perm4.hasSGID());
    EXPECT_TRUE(perm4.hasSticky());
}

// 测试权限检查方法
TEST(PermissionTest, PermissionChecks) {
    Permission perm(0755);
    
    // 所有者权限
    EXPECT_TRUE(perm.hasOwnerRead());
    EXPECT_TRUE(perm.hasOwnerWrite());
    EXPECT_TRUE(perm.hasOwnerExecute());
    
    // 所属组权限
    EXPECT_TRUE(perm.hasGroupRead());
    EXPECT_FALSE(perm.hasGroupWrite());
    EXPECT_TRUE(perm.hasGroupExecute());
    
    // 其他人权限
    EXPECT_TRUE(perm.hasOtherRead());
    EXPECT_FALSE(perm.hasOtherWrite());
    EXPECT_TRUE(perm.hasOtherExecute());
    
    // 特殊权限
    EXPECT_FALSE(perm.hasSUID());
    EXPECT_FALSE(perm.hasSGID());
    EXPECT_FALSE(perm.hasSticky());
}

// 测试权限设置方法
TEST(PermissionTest, PermissionSetters) {
    Permission perm;
    
    perm.setOwnerRead(true);
    perm.setOwnerWrite(true);
    perm.setOwnerExecute(true);
    perm.setGroupRead(true);
    perm.setGroupExecute(true);
    perm.setOtherRead(true);
    perm.setOtherExecute(true);
    
    EXPECT_EQ(perm.toOctal(), 0755);
    EXPECT_EQ(perm.toSymbolic(), "-rwxr-xr-x");
    
    perm.setSUID(true);
    EXPECT_EQ(perm.toOctal(), 04755);
    EXPECT_EQ(perm.toSymbolic(), "-rwsr-xr-x");
}

// 测试安全审计
TEST(PermissionTest, SecurityAudit) {
    // 测试全开放权限
    Permission perm1(0777);
    string audit1 = perm1.performSecurityAudit();
    EXPECT_NE(audit1.find("全开放权限"), string::npos);
    
    // 测试SUID权限
    Permission perm2(04755);
    string audit2 = perm2.performSecurityAudit();
    EXPECT_NE(audit2.find("SUID位已设置"), string::npos);
    
    // 测试安全权限
    Permission perm3(0755);
    string audit3 = perm3.performSecurityAudit();
    EXPECT_NE(audit3.find("未发现明显的权限安全问题"), string::npos);
}

// 测试无效输入
TEST(PermissionTest, InvalidInput) {
    // 无效八进制
    EXPECT_THROW(Permission perm(08000), invalid_argument);
    
    // 无效符号字符串
    EXPECT_THROW(Permission perm("-rwxr-xrx"), invalid_argument);
    EXPECT_THROW(Permission perm("-rwxr-xr-x1"), invalid_argument);
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}