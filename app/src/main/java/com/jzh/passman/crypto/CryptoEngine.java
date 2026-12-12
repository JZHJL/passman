package com.jzh.passman.crypto;

import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/**
 * 加解密引擎：
 * - 数据本体用 AES-256-GCM（认证加密，防篡改）
 * - 数据密钥用 RSA-OAEP 封装（非对称层管密钥）
 *
 * v2 起：RSA 解密分两路 ——
 *   rsaDecrypt    ：标准 JCA（v1 迁移时解旧私钥用）
 *   rsaDecryptKs  ：AndroidKeyStore provider（v2 运行时，解密在 TEE 内完成）
 */
public class CryptoEngine {

    private static final int GCM_NONCE_LEN = 12;
    private static final int GCM_TAG_BITS = 128;

    /** AES-GCM 加密，返回 [nonce(12) + 密文] */
    public static byte[] aesEncrypt(Key key, byte[] plaintext) throws Exception {
        byte[] nonce = Kdf.randomBytes(GCM_NONCE_LEN);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        byte[] ct = c.doFinal(plaintext);
        byte[] out = new byte[nonce.length + ct.length];
        System.arraycopy(nonce, 0, out, 0, nonce.length);
        System.arraycopy(ct, 0, out, nonce.length, ct.length);
        return out;
    }

    /** 输入 [nonce(12) + 密文]，返回明文；密钥错误/被篡改会抛异常 */
    public static byte[] aesDecrypt(Key key, byte[] data) throws Exception {
        if (data == null || data.length < GCM_NONCE_LEN + GCM_TAG_BITS / 8) {
            throw new IllegalArgumentException("密文长度不足");
        }
        byte[] nonce = new byte[GCM_NONCE_LEN];
        System.arraycopy(data, 0, nonce, 0, GCM_NONCE_LEN);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        return c.doFinal(data, GCM_NONCE_LEN, data.length - GCM_NONCE_LEN);
    }

    /** RSA-OAEP 公钥加密（封装数据密钥） */
    public static byte[] rsaEncrypt(PublicKey pub, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(data);
    }

    /** RSA-OAEP 私钥解密（标准 JCA，v1 迁移解旧私钥用） */
    public static byte[] rsaDecrypt(PrivateKey priv, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.DECRYPT_MODE, priv);
        return c.doFinal(data);
    }

    /** RSA-OAEP 私钥解密（显式 AndroidKeyStore provider，v2 运行时用，TEE 内完成） */
    public static byte[] rsaDecryptKs(PrivateKey priv, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "AndroidKeyStore");
        c.init(Cipher.DECRYPT_MODE, priv);
        return c.doFinal(data);
    }

    /** PKCS#8 DER -> PrivateKey（v1 迁移用） */
    public static PrivateKey parsePrivateKey(byte[] der) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /** 敏感字节数组用后即焚（填零，让 GC 前堆里不残留明文） */
    public static void wipe(byte[]... arrays) {
        for (byte[] a : arrays) {
            if (a != null) Arrays.fill(a, (byte) 0);
        }
    }
}
