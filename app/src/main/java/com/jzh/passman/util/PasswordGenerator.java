package com.jzh.passman.util;

import java.security.SecureRandom;

/**
 * 强密码生成器：可调长度、大小写、数字、符号
 */
public class PasswordGenerator {

    private static final String LOWER = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS = "0123456789";
    private static final String SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?";

    private final SecureRandom random = new SecureRandom();

    public String generate(int length, boolean useUpper, boolean useDigits, boolean useSymbols) {
        StringBuilder pool = new StringBuilder(LOWER);
        if (useUpper) pool.append(UPPER);
        if (useDigits) pool.append(DIGITS);
        if (useSymbols) pool.append(SYMBOLS);

        // 长度下限：至少容纳每个选中字符集各 1 个，避免生成结果超过请求长度
        int minLen = 1 + (useUpper ? 1 : 0) + (useDigits ? 1 : 0) + (useSymbols ? 1 : 0);
        if (length < minLen) length = minLen;

        // 保证至少包含每个选中的字符集里的一个字符
        StringBuilder pw = new StringBuilder();
        if (useUpper) pw.append(UPPER.charAt(random.nextInt(UPPER.length())));
        if (useDigits) pw.append(DIGITS.charAt(random.nextInt(DIGITS.length())));
        if (useSymbols) pw.append(SYMBOLS.charAt(random.nextInt(SYMBOLS.length())));
        while (pw.length() < length) {
            pw.append(pool.charAt(random.nextInt(pool.length())));
        }
        // 打乱顺序
        for (int i = pw.length() - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            char t = pw.charAt(i);
            pw.setCharAt(i, pw.charAt(j));
            pw.setCharAt(j, t);
        }
        return pw.toString();
    }
}
