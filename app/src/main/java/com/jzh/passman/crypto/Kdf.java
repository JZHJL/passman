package com.jzh.passman.crypto;

import java.security.SecureRandom;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 密钥派生：主密码/副密码 -> 256 位 AES 密钥
 * 用 PBKDF2WithHmacSHA256（防暴力破解）
 *
 * 迭代次数不再写死：由 KeyManager 落盘管理（K_ITERATIONS），
 * 派生时按存储值执行，支持将来继续升级迭代数而不破坏旧保险库。
 */
public class Kdf {

    /** 兼容旧库的默认值（2026-08-18 之前的保险库没存迭代数，按 30 万处理） */
    public static final int DEFAULT_ITERATIONS = 300_000;
    /** 新保险库使用的迭代数（OWASP 2023+ 建议 60 万） */
    public static final int CURRENT_ITERATIONS = 600_000;

    private static final int KEY_LEN = 256;

    public static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    public static SecretKeySpec deriveKey(String password, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, KEY_LEN);
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] key = f.generateSecret(spec).getEncoded();
        return new SecretKeySpec(key, "AES");
    }
}
