package com.jzh.passman.crypto;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Base64;

import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * 会话解锁（2.1 新增）：
 *
 * 用 Keystore 里"绑定用户认证"的 AES 会话密钥包裹 MK。解锁成功（主+副密码）后
 * 可选启用；此后冷启动/回解锁页可通过系统锁屏认证（锁屏密码 / 指纹 / 人脸，
 * 取决于设备）解出 MK，免去每次输两个密码。会话窗口 12 小时（Keystore 密钥有效期），
 * 到期或认证失败自动回退主/副密码，绝不静默降级。
 *
 * 实现说明：平台 BiometricPrompt 的构造函数是 @hide（Android SDK 不开放），
 * 因此走系统 Keyguard 的"确认设备凭证"流程（createConfirmDeviceCredentialIntent）——
 * 该流程会拉起锁屏认证界面，指纹/人脸可用时同样走这里。
 */
public final class SessionManager {

    private static final String PREFS = "passman_session";
    private static final String K_WRAPPED = "session_wrapped_mk";
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_NONCE_LEN = 12;

    public static final int REQ_CREDENTIAL = 2001;

    private SessionManager() {
    }

    /** 是否已启用会话解锁（本机存在被包裹的 MK + Keystore 会话密钥） */
    public static boolean isEnabled(Context ctx) {
        SharedPreferences p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        return p.contains(K_WRAPPED) && KeystoreHelper.hasSessionKey();
    }

    /** 启用：生成会话密钥并用它包裹 MK 落盘 */
    public static void enable(Context ctx, byte[] mk) throws Exception {
        if (mk == null) throw new IllegalStateException("未解锁");
        KeystoreHelper.generateSessionKey();
        SecretKey sk = KeystoreHelper.getSessionKey();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, sk);
        byte[] nonce = c.getIV();
        byte[] ct = c.doFinal(mk);
        byte[] out = new byte[nonce.length + ct.length];
        System.arraycopy(nonce, 0, out, 0, nonce.length);
        System.arraycopy(ct, 0, out, nonce.length, ct.length);
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString(K_WRAPPED, Base64.encodeToString(out, Base64.NO_WRAP))
                .commit();
        CryptoEngine.wipe(out, ct);
    }

    /** 关闭：删落盘数据 + Keystore 会话密钥 */
    public static void disable(Context ctx) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .remove(K_WRAPPED).commit();
        try {
            KeystoreHelper.deleteSessionKey();
        } catch (Exception ignored) {
        }
    }

    /** 设备是否设置了安全锁屏（可用作会话认证） */
    public static boolean isAvailable(Context ctx) {
        try {
            KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);
            return km != null && km.isDeviceSecure();
        } catch (Throwable t) {
            return false;
        }
    }

    /** 是否支持独立强生物识别（仅用于界面提示，部分厂商实现受限） */
    public static boolean hasStrongBiometric(Context ctx) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                android.hardware.biometrics.BiometricManager bm =
                        ctx.getSystemService(android.hardware.biometrics.BiometricManager.class);
                if (bm == null) return false;
                return bm.canAuthenticate(android.hardware.biometrics.BiometricManager
                        .Authenticators.BIOMETRIC_STRONG)
                        == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS;
            }
            return false;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 构造系统"确认设备凭证/锁屏"认证 Intent；无安全锁屏返回 null */
    public static Intent confirmIntent(Context ctx) {
        try {
            KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);
            if (km == null || !km.isDeviceSecure()) return null;
            Intent i = km.createConfirmDeviceCredentialIntent("解锁密阁", "验证锁屏凭证以解锁");
            if (i != null) {
                i.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
            }
            return i;
        } catch (Throwable t) {
            return null;
        }
    }

    /** 认证通过后调用：用会话密钥解出 MK */
    public static byte[] decryptAfterAuth(Context ctx) throws Exception {
        String s = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(K_WRAPPED, null);
        if (s == null) throw new IllegalStateException("无会话数据");
        byte[] data = Base64.decode(s, Base64.NO_WRAP);
        byte[] nonce = Arrays.copyOfRange(data, 0, GCM_NONCE_LEN);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, KeystoreHelper.getSessionKey(),
                new GCMParameterSpec(GCM_TAG_BITS, nonce));
        return c.doFinal(data, GCM_NONCE_LEN, data.length - GCM_NONCE_LEN);
    }
}
