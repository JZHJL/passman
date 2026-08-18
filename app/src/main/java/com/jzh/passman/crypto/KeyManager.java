package com.jzh.passman.crypto;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * 密钥管家（核心中的核心）：
 *
 * 设备生成 RSA-2048 密钥对
 *   ├─ 公钥：明文存储，用来封装每条数据的 AES 密钥
 *   └─ 私钥：双重封装存储
 *        第1层：AES-GCM( KDF(主密码) , 私钥DER )
 *        第2层：AES-GCM( KDF(副密码) , 第1层密文 )
 *   解锁 = 副密码解开外层 -> 主密码解开内层 -> 拿到私钥
 *   主密码、副密码缺一不可（这就是"主副结合"）
 */
public class KeyManager {

    private static final String PREFS = "passman_keys";
    private static final String K_PUBLIC = "public_key";
    private static final String K_WRAPPED = "wrapped_private";
    private static final String K_SALT_MASTER = "salt_master";
    private static final String K_SALT_SECOND = "salt_second";
    private static final String K_ITERATIONS = "iterations";

    private static final String TAG = "KeyManager";

    private final SharedPreferences prefs;

    public KeyManager(Context ctx) {
        prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** 是否已完成初始化（首次设置过密码） */
    public boolean isInitialized() {
        return prefs.contains(K_WRAPPED);
    }

    /** 首次设置：生成 RSA 密钥对，用主/副密码双重封装私钥并存储 */
    public void init(String masterPassword, String secondPassword) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair pair = gen.generateKeyPair();

        byte[] pub = pair.getPublic().getEncoded();
        byte[] privDer = pair.getPrivate().getEncoded();

        byte[] saltMaster = Kdf.randomBytes(16);
        byte[] saltSecond = Kdf.randomBytes(16);

        // 第1层：主密码加密私钥
        byte[] layer1 = CryptoEngine.aesEncrypt(Kdf.deriveKey(masterPassword, saltMaster, Kdf.CURRENT_ITERATIONS), privDer);
        // 第2层：副密码加密第1层
        byte[] layer2 = CryptoEngine.aesEncrypt(Kdf.deriveKey(secondPassword, saltSecond, Kdf.CURRENT_ITERATIONS), layer1);

        prefs.edit()
                .putString(K_PUBLIC, b64(pub))
                .putString(K_WRAPPED, b64(layer2))
                .putString(K_SALT_MASTER, b64(saltMaster))
                .putString(K_SALT_SECOND, b64(saltSecond))
                .putInt(K_ITERATIONS, Kdf.CURRENT_ITERATIONS)
                .apply();
    }

    /**
     * 解锁：主密码 + 副密码 -> 私钥
     * 任一密码错误会抛异常（GCM 认证失败）
     */
    public PrivateKey unlock(String masterPassword, String secondPassword) throws Exception {
        byte[] layer2 = unb64(prefs.getString(K_WRAPPED, null));
        byte[] saltMaster = unb64(prefs.getString(K_SALT_MASTER, null));
        byte[] saltSecond = unb64(prefs.getString(K_SALT_SECOND, null));
        // 老版本保险库没存迭代数，按默认值兼容解封；新库用存储值
        int iterations = prefs.getInt(K_ITERATIONS, Kdf.DEFAULT_ITERATIONS);
        if (layer2 == null || saltMaster == null || saltSecond == null) {
            throw new IllegalStateException("密钥数据缺失");
        }
        // 副密码解外层
        byte[] layer1 = CryptoEngine.aesDecrypt(Kdf.deriveKey(secondPassword, saltSecond, iterations), layer2);
        // 主密码解内层
        byte[] privDer = CryptoEngine.aesDecrypt(Kdf.deriveKey(masterPassword, saltMaster, iterations), layer1);

        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(new PKCS8EncodedKeySpec(privDer));
    }

    public PublicKey getPublicKey() throws Exception {
        byte[] pub = unb64(prefs.getString(K_PUBLIC, null));
        if (pub == null) throw new IllegalStateException("公钥缺失");
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePublic(new X509EncodedKeySpec(pub));
    }

    /** 改主密码：需要旧主密码 + 副密码解锁，然后用新主密码重新封装 */
    public void changeMasterPassword(String oldMaster, String second, String newMaster) throws Exception {
        PrivateKey priv = unlock(oldMaster, second);
        byte[] privDer = priv.getEncoded();
        byte[] saltMaster = Kdf.randomBytes(16);
        byte[] saltSecond = unb64(prefs.getString(K_SALT_SECOND, null));
        int iterations = prefs.getInt(K_ITERATIONS, Kdf.DEFAULT_ITERATIONS);
        if (saltSecond == null) throw new IllegalStateException("副密码盐缺失");
        byte[] layer1 = CryptoEngine.aesEncrypt(Kdf.deriveKey(newMaster, saltMaster, iterations), privDer);
        byte[] layer2 = CryptoEngine.aesEncrypt(Kdf.deriveKey(second, saltSecond, iterations), layer1);
        prefs.edit()
                .putString(K_WRAPPED, b64(layer2))
                .putString(K_SALT_MASTER, b64(saltMaster))
                .apply();
    }

    private static String b64(byte[] b) {
        return Base64.encodeToString(b, Base64.NO_WRAP);
    }

    private static byte[] unb64(String s) {
        if (s == null) return null;
        return Base64.decode(s, Base64.NO_WRAP);
    }
}
