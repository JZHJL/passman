# 密阁 PassMan 2.0 — 源码包

2026-08-21 由 OC 更新。**设备绑定（Keystore）+ 导出邮箱验证 + S/MIME 加密签名**。

## 2.0 相对 1.0 的变化

### 1. 设备绑定（核心安全升级）
- RSA-2048 私钥生成在 **Android Keystore（TEE 安全芯片）**，私钥永不出芯片
- 即使数据库/密钥封装/备份文件全被复制走，**换台设备也解不开**（除非走正规恢复流程）
- 新增主密钥 MK（32B）由主/副密码双层封装（副密码解外层 → 主密码解内层）
- 条目 dataKey 双重保护：Keystore 公钥 OAEP + MK 的 AES-GCM —— **密码 + 设备双因子，缺一不可**
- 解锁后内存只有 MK（锁定即填零擦除），私钥只剩 Keystore 句柄，不再内存裸奔
- 所有临时 byte[]（私钥 DER、dataKey、明文）用完 `Arrays.fill(0)` 即焚

### 2. 导出邮箱验证
- 点导出 → App 生成 6 位验证码 → 通过 SMTP 自动发到硬编码邮箱 `owner@example.com`（单用户）
- 输入验证码通过后才生成备份 —— 防他人（未持手机邮箱）偷导

### 3. S/MIME 加密 + 签名
- 备份文件 = `EnvelopedData(SignedData(迁移库))`，标准 CMS 格式
- **加密**：用接收方（子涵）公钥证书 → 只有其私钥能解
- **签名**：用发送方（OC sender@example.com）私钥 → 用 OC S/MIME CA 验证来源
- 恢复时选 `.pmbak.smime` → 选子涵的 p12 私钥 + 密码 → 自动解密+验签
- BouncyCastle 1.80（jdk15to18 变体，Android 兼容）

### 兼容性
- 1.0 老库首次解锁自动迁移到 2.0（事务原子，用户无感）
- 1.0 老备份（PASSMAN-BACKUP-1）仍可恢复
- 2.0 备份换机：导出时自动"脱 Keystore"（迁移库格式），新设备恢复后惰性升级

## ⚠️ 待办（等子涵的 S/MIME 证书）

**`app/src/main/assets/smime/recipient_cert.pem` 目前缺失**（只有 README 占位）。
子涵把他的邮箱证书（owner@example.com 的公钥证书）发来后：
1. 放到 `app/src/main/assets/smime/recipient_cert.pem`
2. 重新构建即可

## 证书文件（OC 侧，已生成）

`smime_ca/` 目录：
- `ca_cert.pem` / `ca_key.pem` — OC S/MIME CA（信任锚，验证签名）
- `sender_cert.pem` / `sender_key.pem` — OC 签名证书+私钥
- `sender_smime.p12` — PKCS#12 包（密码在 `（本地保存，不随仓库分发）`）
- 已复制进 APK assets：`ca_cert.pem`、`signer_cert.pem`、`signer_key.pem`

## 构建

### Termux（手机）— 已验证可构建
```bash
cd passman && bash build_manual.sh   # 产物 ~/passman_v2.0.apk
```
依赖：Android SDK（~/app/android-sdk）、JDK 17、qemu-user-x86-64 + Debian amd64 glibc（~/x86root）。

### 树莓派（gradle）
```bash
cd ~/passman && ./gradlew assembleDebug
```
注意 libs/（BouncyCastle jdk15to18）和 assets/ 已就位，直接构建。

## 已知取舍（子涵拍板）
- 邮箱/SMTP 凭据硬编码在 `assets/smtp_config.properties`（单用户，反编译可提取）
- 签名私钥在 assets 里（非 Keystore），反编译可提取——只影响"伪造备份"，不影响加密数据安全
- 163 邮箱 S/MIME：网页版不支持解密，建议用支持 S/MIME 的客户端或密阁内恢复
