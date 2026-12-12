package com.jzh.passman.crypto;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import com.jzh.passman.db.DbHelper;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;

/**
 * 密钥管家 2.1（Keystore 双因子 + 恢复码）：
 *
 * 设备端：RSA-2048 私钥生成在 Android Keystore（优先 StrongBox，回退 TEE），
 *         私钥永不出安全芯片 —— root + 内存 dump 也拿不到私钥明文。
 * 密码端：随机主密钥 MK（32B）由主/副密码双层封装存储
 *         （副密码解外层 → 主密码解内层 → MK），缺一不可。
 * 恢复码：32 字符 Crockford Base32，派生 KEK 另包一份 MK；
 *         忘记主/副密码时用恢复码救急（方案建议与设备分开保存）。
 * 条目：  data_key_ct = AES-GCM(MK, RSA-OAEP(Keystore公钥, dataKey))
 *         解密需要 密码(MK) + 设备(Keystore私钥) 双因素。
 *
 * 解锁后内存里只有 MK（可擦除 byte[]），私钥仅存 Keystore 句柄。
 * 锁定 = MK 填零，数据立刻变回密文。
 */
public class KeyManager {

    private static final String PREFS = "passman_keys";
    private static final String K_SCHEMA = "schema";
    private static final String SCHEMA_V2 = "v2";
    private static final String K_PUBLIC = "public_key_v2";
    private static final String K_WRAPPED_MK = "wrapped_mk";
    private static final String K_SALT_MASTER = "salt_master";
    private static final String K_SALT_SECOND = "salt_second";
    private static final String K_ITERATIONS = "iterations";
    /** v1 遗留键（2.0 迁移后删除） */
    private static final String K_LEGACY_WRAPPED = "wrapped_private";
    private static final String K_LEGACY_PUBLIC = "public_key";

    /** 恢复码相关（2.1） */
    private static final String K_REC_WRAPPED = "rec_wrapped_mk";
    private static final String K_REC_SALT = "rec_salt";
    /** 设备安全级别展示用 */
    private static final String K_HSM_LEVEL = "hsm_level";

    public static final String KEYSTORE_ALIAS = KeystoreHelper.RSA_ALIAS;

    /** 迁移格式（备份/恢复用）data_key_ct 长度：12 nonce + 32 key + 16 tag */
    public static final int DATAKEY_MIGRATED_LEN = 12 + 32 + 16;
    /** 标准 v2 格式：12 nonce + 256 RSA 密文 + 16 tag */
    public static final int DATAKEY_V2_LEN = 12 + 256 + 16;

    private final Context ctx;
    private final SharedPreferences prefs;

    public KeyManager(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public boolean isInitialized() {
        return prefs.contains(K_WRAPPED_MK) || prefs.contains(K_LEGACY_WRAPPED);
    }

    public boolean isV1Legacy() {
        return !prefs.contains(K_WRAPPED_MK) && prefs.contains(K_LEGACY_WRAPPED);
    }

    /** 设备密钥当前安全级别（StrongBox / TEE / ...），用于界面展示 */
    public String hsmLevel() {
        return prefs.getString(K_HSM_LEVEL, "未知");
    }

    /**
     * 首次设置：
     * 1. Keystore 生成 RSA-2048（StrongBox 优先）
     * 2. 随机 MK
     * 3. MK 双层封装：AES-GCM(副密码KDF, AES-GCM(主密码KDF, MK))
     * 4. 生成恢复码并封装一份 MK
     *
     * @return 生成的恢复码（调用方负责展示让用户保存）
     */
    public String init(String masterPassword, String secondPassword) throws Exception {
        String level = KeystoreHelper.generateRsaKeyPair();
        PublicKey rsaPub = KeystoreHelper.getRsaPublicKey();
        byte[] pub = rsaPub.getEncoded();

        byte[] mk = Kdf.randomBytes(32);
        byte[] saltMaster = Kdf.randomBytes(16);
        byte[] saltSecond = Kdf.randomBytes(16);
        byte[] layer1 = CryptoEngine.aesEncrypt(
                Kdf.deriveKey(masterPassword, saltMaster, Kdf.CURRENT_ITERATIONS), mk);
        byte[] layer2 = CryptoEngine.aesEncrypt(
                Kdf.deriveKey(secondPassword, saltSecond, Kdf.CURRENT_ITERATIONS), layer1);

        String recoveryCode = RecoveryCode.generate();
        byte[] saltRec = Kdf.randomBytes(16);
        byte[] recLayer = CryptoEngine.aesEncrypt(
                Kdf.deriveKey(RecoveryCode.normalize(recoveryCode), saltRec, Kdf.CURRENT_ITERATIONS), mk);

        prefs.edit()
                .putString(K_SCHEMA, SCHEMA_V2)
                .putString(K_PUBLIC, b64(pub))
                .putString(K_WRAPPED_MK, b64(layer2))
                .putString(K_SALT_MASTER, b64(saltMaster))
                .putString(K_SALT_SECOND, b64(saltSecond))
                .putInt(K_ITERATIONS, Kdf.CURRENT_ITERATIONS)
                .putString(K_REC_WRAPPED, b64(recLayer))
                .putString(K_REC_SALT, b64(saltRec))
                .putString(K_HSM_LEVEL, level)
                .commit();
        CryptoEngine.wipe(mk, saltMaster, saltSecond, saltRec, layer1, layer2, recLayer);
        return recoveryCode;
    }

    /**
     * 解锁：主+副密码 -> MK 字节。检测到 v1 老库时先自动迁移到 v2。
     */
    public byte[] unlock(String masterPassword, String secondPassword) throws Exception {
        if (isV1Legacy()) {
            migrateV1ToV2(masterPassword, secondPassword);
        }
        byte[] layer2 = unb64(prefs.getString(K_WRAPPED_MK, null));
        byte[] saltMaster = unb64(prefs.getString(K_SALT_MASTER, null));
        byte[] saltSecond = unb64(prefs.getString(K_SALT_SECOND, null));
        int iterations = prefs.getInt(K_ITERATIONS, Kdf.DEFAULT_ITERATIONS);
        if (layer2 == null || saltMaster == null || saltSecond == null) {
            throw new IllegalStateException("密钥数据缺失");
        }
        try {
            byte[] layer1 = CryptoEngine.aesDecrypt(
                    Kdf.deriveKey(secondPassword, saltSecond, iterations), layer2);
            try {
                return CryptoEngine.aesDecrypt(
                        Kdf.deriveKey(masterPassword, saltMaster, iterations), layer1);
            } finally {
                CryptoEngine.wipe(layer1);
            }
        } finally {
            CryptoEngine.wipe(layer2, saltMaster, saltSecond);
        }
    }

    // ================= 恢复码（2.1） =================

    public boolean hasRecoveryCode() {
        return prefs.contains(K_REC_WRAPPED) && prefs.contains(K_REC_SALT);
    }

    /** 用恢复码解锁得到 MK（相同设备；条目仍需 Keystore 私钥，故仅用于忘记密码自救） */
    public byte[] unlockWithRecoveryCode(String code) throws Exception {
        byte[] rec = unb64(prefs.getString(K_REC_WRAPPED, null));
        byte[] salt = unb64(prefs.getString(K_REC_SALT, null));
        int iterations = prefs.getInt(K_ITERATIONS, Kdf.DEFAULT_ITERATIONS);
        if (rec == null || salt == null) throw new IllegalStateException("本机未设置恢复码");
        try {
            return CryptoEngine.aesDecrypt(
                    Kdf.deriveKey(RecoveryCode.normalize(code), salt, iterations), rec);
        } finally {
            CryptoEngine.wipe(rec, salt);
        }
    }

    /** 生成新恢复码（已解锁状态下调用，用当前 MK 重新封装）。返回新码 */
    public String createRecoveryCode(byte[] mk) throws Exception {
        if (mk == null) throw new IllegalStateException("未解锁");
        String recoveryCode = RecoveryCode.generate();
        byte[] saltRec = Kdf.randomBytes(16);
        byte[] recLayer = CryptoEngine.aesEncrypt(
                Kdf.deriveKey(RecoveryCode.normalize(recoveryCode), saltRec, Kdf.CURRENT_ITERATIONS), mk);
        prefs.edit()
                .putString(K_REC_WRAPPED, b64(recLayer))
                .putString(K_REC_SALT, b64(saltRec))
                .commit();
        CryptoEngine.wipe(saltRec, recLayer);
        return recoveryCode;
    }

    // ================= 密码管理 =================

    /** 改主密码：旧主+副解锁 MK，新主重新封装（条目不动，O(1)） */
    public void changeMasterPassword(String oldMaster, String second, String newMaster) throws Exception {
        byte[] mk = unlock(oldMaster, second);
        try {
            byte[] saltMaster = Kdf.randomBytes(16);
            byte[] saltSecond = unb64(prefs.getString(K_SALT_SECOND, null));
            int iterations = prefs.getInt(K_ITERATIONS, Kdf.DEFAULT_ITERATIONS);
            if (saltSecond == null) throw new IllegalStateException("副密码盐缺失");
            byte[] layer1 = CryptoEngine.aesEncrypt(
                    Kdf.deriveKey(newMaster, saltMaster, iterations), mk);
            byte[] layer2 = CryptoEngine.aesEncrypt(
                    Kdf.deriveKey(second, saltSecond, iterations), layer1);
            prefs.edit()
                    .putString(K_WRAPPED_MK, b64(layer2))
                    .putString(K_SALT_MASTER, b64(saltMaster))
                    .apply();
            CryptoEngine.wipe(layer1, layer2, saltMaster, saltSecond);
        } finally {
            CryptoEngine.wipe(mk);
        }
    }

    /** 1.0 → 2.0 迁移：旧私钥解出所有 dataKey → Keystore 公钥 + MK 重封装（事务原子） */
    private void migrateV1ToV2(String master, String second) throws Exception {
        byte[] layer2 = unb64(prefs.getString(K_LEGACY_WRAPPED, null));
        byte[] saltMaster = unb64(prefs.getString(K_SALT_MASTER, null));
        byte[] saltSecond = unb64(prefs.getString(K_SALT_SECOND, null));
        int iterations = prefs.getInt(K_ITERATIONS, Kdf.DEFAULT_ITERATIONS);
        if (layer2 == null || saltMaster == null || saltSecond == null) {
            throw new IllegalStateException("1.0 密钥数据缺失");
        }
        PrivateKey oldPriv;
        try {
            byte[] layer1 = CryptoEngine.aesDecrypt(
                    Kdf.deriveKey(second, saltSecond, iterations), layer2);
            try {
                byte[] privDer = CryptoEngine.aesDecrypt(
                        Kdf.deriveKey(master, saltMaster, iterations), layer1);
                try {
                    oldPriv = CryptoEngine.parsePrivateKey(privDer);
                } finally {
                    CryptoEngine.wipe(privDer);
                }
            } finally {
                CryptoEngine.wipe(layer1);
            }
        } finally {
            CryptoEngine.wipe(layer2, saltMaster, saltSecond);
        }

        String level = KeystoreHelper.generateRsaKeyPair();
        PublicKey newPub = KeystoreHelper.getRsaPublicKey();
        byte[] pub = newPub.getEncoded();
        byte[] mk = Kdf.randomBytes(32);
        byte[] newSaltMaster = Kdf.randomBytes(16);
        byte[] newSaltSecond = Kdf.randomBytes(16);

        try {
            DbHelper db = new DbHelper(ctx);
            db.migrateEntriesV1ToV2(oldPriv, newPub, mk);

            byte[] layer1 = CryptoEngine.aesEncrypt(
                    Kdf.deriveKey(master, newSaltMaster, Kdf.CURRENT_ITERATIONS), mk);
            byte[] layer2new = CryptoEngine.aesEncrypt(
                    Kdf.deriveKey(second, newSaltSecond, Kdf.CURRENT_ITERATIONS), layer1);
            boolean ok = prefs.edit()
                    .putString(K_SCHEMA, SCHEMA_V2)
                    .putString(K_PUBLIC, b64(pub))
                    .putString(K_WRAPPED_MK, b64(layer2new))
                    .putString(K_SALT_MASTER, b64(newSaltMaster))
                    .putString(K_SALT_SECOND, b64(newSaltSecond))
                    .putInt(K_ITERATIONS, Kdf.CURRENT_ITERATIONS)
                    .putString(K_HSM_LEVEL, level)
                    .remove(K_LEGACY_WRAPPED)
                    .remove(K_LEGACY_PUBLIC)
                    .commit();
            if (!ok) throw new IllegalStateException("迁移写入失败");
            CryptoEngine.wipe(layer1, layer2new);
            // 迁移完成后顺手补一份恢复码
            try {
                createRecoveryCode(mk);
            } catch (Exception ignored) {
            }
        } finally {
            CryptoEngine.wipe(mk, newSaltMaster, newSaltSecond, pub);
        }
    }

    // ================= Keystore 静态访问（转调 KeystoreHelper） =================

    /** 删除旧密钥对并重新生成（备份恢复时调用） */
    public static void resetKeystoreKeyPair() throws Exception {
        KeystoreHelper.generateRsaKeyPair();
    }

    public static PublicKey getKeystorePublicKey() throws Exception {
        return KeystoreHelper.getRsaPublicKey();
    }

    public static PrivateKey getKeystorePrivateKey() throws Exception {
        return KeystoreHelper.getRsaPrivateKey();
    }

    /**
     * 解开条目 dataKey，兼容两种格式（按长度区分）：
     * - v2 标准（284B）：MK 解外层 → E1 → Keystore 私钥解内层 → dataKey
     * - 迁移/备份格式（60B）：MK 直接解 → dataKey
     */
    public static byte[] unwrapDataKey(byte[] mk, byte[] dataKeyCt) throws Exception {
        if (mk == null) throw new IllegalStateException("未解锁");
        if (dataKeyCt == null || dataKeyCt.length == 0) {
            throw new IllegalArgumentException("dataKey 密文为空");
        }
        javax.crypto.spec.SecretKeySpec mkSpec = new javax.crypto.spec.SecretKeySpec(mk, "AES");
        if (dataKeyCt.length == DATAKEY_MIGRATED_LEN) {
            return CryptoEngine.aesDecrypt(mkSpec, dataKeyCt);
        }
        byte[] e1 = CryptoEngine.aesDecrypt(mkSpec, dataKeyCt);
        try {
            return CryptoEngine.rsaDecryptKs(getKeystorePrivateKey(), e1);
        } finally {
            CryptoEngine.wipe(e1);
        }
    }

    private static String b64(byte[] b) {
        return Base64.encodeToString(b, Base64.NO_WRAP);
    }

    private static byte[] unb64(String s) {
        if (s == null) return null;
        return Base64.decode(s, Base64.NO_WRAP);
    }

    // ================= 恢复码工具 =================

    /** Crockford Base32 恢复码：20 字节随机 → 32 字符，避开易混字符 */
    public static final class RecoveryCode {
        private static final char[] ALPHABET =
                "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray();

        public static String generate() {
            byte[] raw = new byte[20];
            new SecureRandom().nextBytes(raw);
            String enc = encode(raw);
            CryptoEngine.wipe(raw);
            return group(enc);
        }

        /** 归一化：去分隔符、大写、修正易混字符（I/L→1，O→0） */
        public static String normalize(String code) {
            if (code == null) return "";
            StringBuilder sb = new StringBuilder();
            for (char c : code.toUpperCase().toCharArray()) {
                if (c == 'I' || c == 'L') c = '1';
                else if (c == 'O') c = '0';
                if (Character.isLetterOrDigit(c)) sb.append(c);
            }
            return sb.toString();
        }

        /** 每 4 字符插入 "-"，便于抄写 */
        public static String group(String enc) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < enc.length(); i++) {
                if (i > 0 && i % 4 == 0) sb.append('-');
                sb.append(enc.charAt(i));
            }
            return sb.toString();
        }

        private static String encode(byte[] data) {
            StringBuilder sb = new StringBuilder();
            int buffer = 0, bitsLeft = 0;
            for (byte b : data) {
                buffer = (buffer << 8) | (b & 0xFF);
                bitsLeft += 8;
                while (bitsLeft >= 5) {
                    bitsLeft -= 5;
                    sb.append(ALPHABET[(buffer >> bitsLeft) & 0x1F]);
                }
            }
            if (bitsLeft > 0) {
                sb.append(ALPHABET[(buffer << (5 - bitsLeft)) & 0x1F]);
            }
            return sb.toString();
        }
    }
}
