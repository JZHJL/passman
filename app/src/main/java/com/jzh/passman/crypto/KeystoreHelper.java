package com.jzh.passman.crypto;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.KeySpec;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;

/**
 * Keystore 辅助（2.1 新增）：
 *
 * 1) RSA 设备密钥：优先生成到 StrongBox（独立安全芯片），不可用则回退 TEE。
 *    StrongBox 抗物理提取更强，但部分机型/芯片不支持，必须优雅回退。
 * 2) 会话 AES 密钥：绑定"用户认证"（生物识别/锁屏凭证），
 *    用于包裹 MK，实现"指纹解锁、不用每次输主/副密码"。
 *
 * 所有密钥都不可导出，加解密在安全硬件内完成。
 */
public final class KeystoreHelper {

    public static final String RSA_ALIAS = "passman_rsa_v2";
    public static final String SESSION_ALIAS = "passman_mk_session";

    /** 会话免密窗口：12 小时（方案建议上限），到期回退主/副密码 */
    public static final int SESSION_VALIDITY_SECONDS = 12 * 3600;

    private KeystoreHelper() {
    }

    // ================= RSA 设备密钥 =================

    /**
     * 生成（或重建）RSA-2048 设备密钥对。
     * @return 实际落地位置："StrongBox" / "TEE" / "TEE(unknown)"
     */
    public static String generateRsaKeyPair() throws Exception {
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                genRsa(true);
                return "StrongBox";
            } catch (Throwable ignored) {
                // StrongBoxUnavailableException / 芯片能力不足 / 生成失败 → 回退
            }
        }
        genRsa(false);
        try {
            return securityLevelOfRsa();
        } catch (Throwable t) {
            return "TEE";
        }
    }

    private static void genRsa(boolean strongBox) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(RSA_ALIAS)) ks.deleteEntry(RSA_ALIAS);

        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                RSA_ALIAS, KeyProperties.PURPOSE_DECRYPT)
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setKeySize(2048);
        if (strongBox) {
            b.setIsStrongBoxBacked(true);
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
        kpg.initialize(b.build());
        kpg.generateKeyPair();
    }

    /** 查询 RSA 私钥当前所在安全级别（TRUSTED_ENVIRONMENT / STRONGBOX / SOFTWARE） */
    public static String securityLevelOfRsa() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        PrivateKey priv = (PrivateKey) ks.getKey(RSA_ALIAS, null);
        if (priv == null) return "none";
        KeyFactoryHolder kf = new KeyFactoryHolder();
        KeyInfo info = kf.getKeyInfo(priv);
        int level = info.getSecurityLevel();
        if (level == KeyProperties.SECURITY_LEVEL_STRONGBOX) return "StrongBox";
        if (level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) return "TEE";
        return "SOFTWARE";
    }

    public static void deleteRsaKeyPair() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(RSA_ALIAS)) ks.deleteEntry(RSA_ALIAS);
    }

    public static PublicKey getRsaPublicKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        java.security.cert.Certificate cert = ks.getCertificate(RSA_ALIAS);
        if (cert == null) throw new IllegalStateException("Keystore 密钥不存在（设备数据被清除？请从备份恢复）");
        return cert.getPublicKey();
    }

    public static PrivateKey getRsaPrivateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        PrivateKey priv = (PrivateKey) ks.getKey(RSA_ALIAS, null);
        if (priv == null) throw new IllegalStateException("Keystore 私钥不可用");
        return priv;
    }

    // ================= 会话 AES 密钥（绑定用户认证） =================

    /** 生成/重建绑定用户认证的会话 AES 密钥 */
    public static void generateSessionKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(SESSION_ALIAS)) ks.deleteEntry(SESSION_ALIAS);

        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                SESSION_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setUserAuthenticationParameters(
                    SESSION_VALIDITY_SECONDS,
                    KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
        } else {
            b.setUserAuthenticationValidityDurationSeconds(SESSION_VALIDITY_SECONDS);
        }
        KeyGenerator kg = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(b.build());
        kg.generateKey();
    }

    public static boolean hasSessionKey() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            return ks.containsAlias(SESSION_ALIAS);
        } catch (Exception e) {
            return false;
        }
    }

    public static SecretKey getSessionKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        SecretKey k = (SecretKey) ks.getKey(SESSION_ALIAS, null);
        if (k == null) throw new IllegalStateException("会话密钥不存在");
        return k;
    }

    public static void deleteSessionKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(SESSION_ALIAS)) ks.deleteEntry(SESSION_ALIAS);
    }

    // ================= 内部工具 =================

    /** KeyInfo 只能通过 SecretKeyFactory/KeyFactory(AndroidKeyStore) 取 */
    private static final class KeyFactoryHolder {
        KeyInfo getKeyInfo(PrivateKey priv) throws Exception {
            java.security.KeyFactory kf = java.security.KeyFactory.getInstance(
                    priv.getAlgorithm(), "AndroidKeyStore");
            KeySpec spec = kf.getKeySpec(priv, KeyInfo.class);
            return (KeyInfo) spec;
        }
    }

    /** 备用：会话密钥的安全级别 */
    public static String securityLevelOfSession() {
        try {
            SecretKey k = getSessionKey();
            SecretKeyFactory skf = SecretKeyFactory.getInstance(k.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = (KeyInfo) skf.getKeySpec(k, KeyInfo.class);
            int level = info.getSecurityLevel();
            if (level == KeyProperties.SECURITY_LEVEL_STRONGBOX) return "StrongBox";
            if (level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) return "TEE";
            return "SOFTWARE";
        } catch (Throwable t) {
            return "unknown";
        }
    }
}
