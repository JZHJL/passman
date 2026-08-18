package com.jzh.passman.db;

/**
 * 密码条目模型（内存里的明文形态）
 * 落库时敏感字段全部加密，只有解锁后才能看到明文
 */
public class Entry {
    public long id;
    public String site;      // 网站/服务名
    public String username;  // 用户名
    public String password;  // 密码
    public String note;      // 备注
    public long createdAt;
    public long updatedAt;

    public Entry() {
        createdAt = System.currentTimeMillis();
        updatedAt = createdAt;
    }
}
