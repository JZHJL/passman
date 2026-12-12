# 密阁 PassMan 2.1 — 变更说明

2026-09-13 由 OC 更新（基于 2.0）。目标：解决「难登录」「密钥进安全芯片再进一步」「手机坏/忘记密码的恢复」。

## 2.1 相对 2.0 的变化

### 1. 快速解锁（会话密钥 + 系统认证）—— 解决"难登录"
- Keystore 新增一把**绑定用户认证的 AES 会话密钥**（`passman_mk_session`，不可导出）。
- 主/副密码解锁成功后可选开启：用会话密钥把 MK 包一份落盘；此后 12 小时内，
  冷启动/回解锁页可直接走**系统锁屏认证（锁屏密码 / 指纹 / 人脸，取决于设备）**解出 MK。
- 会话窗口 **12 小时**；到期、认证失败、换机一律回退主/副密码，绝不静默降级。
- 解锁页会自动弹一次系统认证；`安全` 菜单可随时开启/关闭。
- 实现备注：平台 `android.hardware.biometrics.BiometricPrompt` 构造函数是 @hide（SDK 不开放），
  故走 `KeyguardManager.createConfirmDeviceCredentialIntent`，认证界面由系统锁屏提供，
  指纹/人脸在锁屏可用时同样生效。

### 2. 安全芯片再进一步（StrongBox 优先）
- 设备 RSA-2048 密钥生成：**API 28+ 优先 StrongBox**（独立安全芯片），
  不支持则自动回退 TEE（`StrongBoxUnavailableException` 不再导致失败）。
- 新增安全级别记录与展示（`安全` 菜单显示 `StrongBox` / `TEE`）。

### 3. 恢复码 —— 忘记密码的自救通道
- 首次创建保险库时生成 **32 字符 Crockford Base32 恢复码**（20 字节随机，
  避开 I/L/O 易混字符），一次性完整展示，提示抄写/异地保存。
- 恢复码派生 KEK 另包一份 MK：忘记主/副密码时可在**本机**用它解出 MK 解锁。
- `安全` 菜单可查看/重新生成（重新生成会让旧码立即失效）。
- 范围说明：恢复码只救"同设备 + 忘记密码"；**换机恢复**仍走 S/MIME 加密备份 + p12 私钥。

### 4. 恢复流程加固
- 恢复备份时清除旧恢复码、关闭会话解锁，避免旧凭据残留造成误判。

## 兼容性
- 2.0 老库直接沿用（Keystore 别名不变，不重建设备密钥）；升级后可在 `安全` 菜单补生成恢复码、开启快速解锁。
- 1.0 老库仍自动迁移（迁移完成后顺带补一份恢复码）。
- 1.0 / 2.0 备份格式均可恢复。

## 构建
```bash
cd passman && bash build_manual.sh   # 产物 ~/passman_v2.1.apk（debug 签名）
```
versionCode 4 / versionName 2.1；`AndroidManifest.xml` 同时声明版本号（手动构建也会写入）。

## 新增/改动文件
- 新增 `crypto/KeystoreHelper.java`（StrongBox/TEE 生成、安全级别、会话密钥）
- 新增 `crypto/SessionManager.java`（会话解锁）
- 改 `crypto/KeyManager.java`（StrongBox、恢复码、init 返回恢复码）
- 改 `UnlockActivity.java`（快速解锁按钮、恢复码入口、创建后展示恢复码）
- 改 `MainActivity.java`（`安全` 菜单：级别 / 快速解锁开关 / 恢复码）
- 改 `util/BackupManager.java`（恢复时清理恢复码）
- 改 `AndroidManifest.xml`（USE_BIOMETRIC + 版本号）、`strings.xml`、两个 layout、`app/build.gradle`

## 待验证（真机）
- 开启快速解锁后，冷启动是否弹出系统认证并成功解出 MK；
- StrongBox 机型上安全级别显示是否正确、RSA 生成是否明显变慢；
- 恢复码在本机解锁是否可用；S/MIME 备份→恢复全链路。

## 许可证

本项目以 **MIT** 许可证开源，详见 [LICENSE](LICENSE)。
