package com.jzh.passman.db;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import com.jzh.passman.crypto.CryptoEngine;
import com.jzh.passman.crypto.KeyManager;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import javax.crypto.spec.SecretKeySpec;

/**
 * 数据库：SQLite 全密文存储，绝不落明文
 *
 * 每条目加密结构（v2）：
 *   site_ct      = AES-GCM(数据密钥, 网站名)
 *   data_key_ct  = AES-GCM(MK, RSA-OAEP(Keystore公钥, 随机256位数据密钥))
 *   username_ct  = AES-GCM(数据密钥, 用户名)
 *   password_ct  = AES-GCM(数据密钥, 密码)
 *   note_ct      = AES-GCM(数据密钥, 备注)
 *
 * data_key_ct 两种格式（按长度区分，自动兼容）：
 *   - v2 标准（284B）：MK 解外层 → Keystore 私钥解内层（双因子）
 *   - 迁移/备份格式（60B）：MK 直接解（备份恢复后的临时形态，访问时自动升级回 v2）
 *
 * 安全策略：列表只解密 site/username（listEntriesLight），
 * 密码/备注按需单条解密（getEntry），内存里不驻留全部明文，
 * 所有 dataKey/明文字节用完即焚（fill 零）。
 */
public class DbHelper extends SQLiteOpenHelper {

    private static final String DB_NAME = "passman.db";
    private static final int DB_VERSION = 2;

    public DbHelper(Context ctx) {
        super(ctx, DB_NAME, null, DB_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE entries (" +
                "id INTEGER PRIMARY KEY AUTOINCREMENT," +
                "site TEXT NOT NULL DEFAULT ''," +      // v1 遗留明文列，v2 起恒为空
                "site_ct BLOB," +                        // v2：加密的网站名
                "username_ct BLOB NOT NULL," +
                "password_ct BLOB NOT NULL," +
                "note_ct BLOB," +
                "data_key_ct BLOB NOT NULL," +
                "created_at INTEGER," +
                "updated_at INTEGER)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldV, int newV) {
        if (oldV < 2) {
            // v1 -> v2：新增 site_ct 列；旧明文保留在 site 列，解锁后由 migrateLegacySites 加密迁移
            db.execSQL("ALTER TABLE entries ADD COLUMN site_ct BLOB");
        }
    }

    /** 新增条目：内部完成加密（MK + Keystore 公钥双因子封装 dataKey） */
    public long addEntry(byte[] mk, PublicKey pub, Entry e) throws Exception {
        byte[] dataKey = new byte[32];
        new SecureRandom().nextBytes(dataKey);
        SecretKeySpec key = new SecretKeySpec(dataKey, "AES");
        byte[] e1 = CryptoEngine.rsaEncrypt(pub, dataKey);
        byte[] wrapped = CryptoEngine.aesEncrypt(new SecretKeySpec(mk, "AES"), e1);
        try {
            ContentValues v = new ContentValues();
            v.put("site", "");
            v.put("site_ct", CryptoEngine.aesEncrypt(key, str(e.site)));
            v.put("username_ct", CryptoEngine.aesEncrypt(key, str(e.username)));
            v.put("password_ct", CryptoEngine.aesEncrypt(key, str(e.password)));
            v.put("note_ct", CryptoEngine.aesEncrypt(key, str(e.note)));
            v.put("data_key_ct", wrapped);
            v.put("created_at", e.createdAt);
            v.put("updated_at", e.updatedAt);
            return getWritableDatabase().insert("entries", null, v);
        } finally {
            CryptoEngine.wipe(dataKey, e1, wrapped);
        }
    }

    /** 更新条目：重新生成数据密钥加密（旧密钥作废） */
    public boolean updateEntry(byte[] mk, PublicKey pub, Entry e) throws Exception {
        byte[] dataKey = new byte[32];
        new SecureRandom().nextBytes(dataKey);
        SecretKeySpec key = new SecretKeySpec(dataKey, "AES");
        byte[] e1 = CryptoEngine.rsaEncrypt(pub, dataKey);
        byte[] wrapped = CryptoEngine.aesEncrypt(new SecretKeySpec(mk, "AES"), e1);
        try {
            ContentValues v = new ContentValues();
            v.put("site", "");
            v.put("site_ct", CryptoEngine.aesEncrypt(key, str(e.site)));
            v.put("username_ct", CryptoEngine.aesEncrypt(key, str(e.username)));
            v.put("password_ct", CryptoEngine.aesEncrypt(key, str(e.password)));
            v.put("note_ct", CryptoEngine.aesEncrypt(key, str(e.note)));
            v.put("data_key_ct", wrapped);
            v.put("updated_at", System.currentTimeMillis());
            return getWritableDatabase().update("entries", v, "id=?", new String[]{String.valueOf(e.id)}) > 0;
        } finally {
            CryptoEngine.wipe(dataKey, e1, wrapped);
        }
    }

    public boolean deleteEntry(long id) {
        return getWritableDatabase().delete("entries", "id=?", new String[]{String.valueOf(id)}) > 0;
    }

    /**
     * 轻量列表：只解 site/username，密码/备注不解密（保持 null）。
     * 内存里只有 id + 网站名 + 用户名，敏感内容按需单条取。
     */
    public List<Entry> listEntriesLight(byte[] mk, String query) throws Exception {
        List<Entry> list = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT id, site, site_ct, username_ct, data_key_ct FROM entries ORDER BY updated_at DESC", null)) {
            while (c.moveToNext()) {
                try {
                    long id = c.getLong(c.getColumnIndexOrThrow("id"));
                    byte[] dataKey = unwrapAndUpgrade(mk, id, c.getBlob(c.getColumnIndexOrThrow("data_key_ct")));
                    try {
                        SecretKeySpec key = new SecretKeySpec(dataKey, "AES");
                        Entry e = new Entry();
                        e.id = id;
                        e.site = decryptSite(c, key);
                        e.username = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("username_ct"))));
                        list.add(e);
                    } finally {
                        CryptoEngine.wipe(dataKey);
                    }
                } catch (Exception ignored) {
                    // 单条损坏/被篡改，跳过，不让整个列表崩
                }
            }
        }
        if (query != null && !query.isEmpty()) {
            String q = query.toLowerCase();
            List<Entry> out = new ArrayList<>();
            for (Entry e : list) {
                if ((e.site != null && e.site.toLowerCase().contains(q))
                        || (e.username != null && e.username.toLowerCase().contains(q))) {
                    out.add(e);
                }
            }
            return out;
        }
        return list;
    }

    /** 按 id 取单条（完整解密：含密码/备注）。只在查看/编辑/复制时调用，用完即弃 */
    public Entry getEntry(byte[] mk, long id) throws Exception {
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT * FROM entries WHERE id=?", new String[]{String.valueOf(id)})) {
            if (c.moveToFirst()) return readEntry(c, mk);
        }
        return null;
    }

    /** 从游标读一行并完整解密 */
    private Entry readEntry(Cursor c, byte[] mk) throws Exception {
        long id = c.getLong(c.getColumnIndexOrThrow("id"));
        byte[] dataKey = unwrapAndUpgrade(mk, id, c.getBlob(c.getColumnIndexOrThrow("data_key_ct")));
        try {
            SecretKeySpec key = new SecretKeySpec(dataKey, "AES");
            Entry e = new Entry();
            e.id = id;
            e.site = decryptSite(c, key);
            e.username = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("username_ct"))));
            e.password = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("password_ct"))));
            e.note = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("note_ct"))));
            e.createdAt = c.getLong(c.getColumnIndexOrThrow("created_at"));
            e.updatedAt = c.getLong(c.getColumnIndexOrThrow("updated_at"));
            return e;
        } finally {
            CryptoEngine.wipe(dataKey);
        }
    }

    /**
     * 解出条目 dataKey；若密文是迁移格式（60B，备份恢复后的临时形态），
     * 顺手升级回 v2 双因子格式（Keystore 公钥 + MK 重封装）并写回，幂等。
     */
    private byte[] unwrapAndUpgrade(byte[] mk, long id, byte[] dataKeyCt) throws Exception {
        byte[] dataKey = KeyManager.unwrapDataKey(mk, dataKeyCt);
        if (dataKeyCt != null && dataKeyCt.length == KeyManager.DATAKEY_MIGRATED_LEN) {
            try {
                PublicKey pub = KeyManager.getKeystorePublicKey();
                byte[] e1 = CryptoEngine.rsaEncrypt(pub, dataKey);
                byte[] wrapped = CryptoEngine.aesEncrypt(new SecretKeySpec(mk, "AES"), e1);
                try {
                    ContentValues v = new ContentValues();
                    v.put("data_key_ct", wrapped);
                    getWritableDatabase().update("entries", v, "id=?", new String[]{String.valueOf(id)});
                } finally {
                    CryptoEngine.wipe(e1, wrapped);
                }
            } catch (Exception ignored) {
                // 升级失败不影响本次解密（下次访问再试）
            }
        }
        return dataKey;
    }

    /**
     * v1 → v2 条目迁移：旧私钥解出每个 dataKey → Keystore 公钥 OAEP → MK 封装。
     * 在单个事务内执行，配合 prefs 切换实现原子升级。
     */
    public void migrateEntriesV1ToV2(PrivateKey oldPriv, PublicKey newPub, byte[] mk) throws Exception {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            List<Long> ids = new ArrayList<>();
            List<byte[]> oldCts = new ArrayList<>();
            try (Cursor c = db.rawQuery("SELECT id, data_key_ct FROM entries", null)) {
                while (c.moveToNext()) {
                    ids.add(c.getLong(0));
                    oldCts.add(c.getBlob(1));
                }
            }
            for (int i = 0; i < ids.size(); i++) {
                byte[] dataKey = CryptoEngine.rsaDecrypt(oldPriv, oldCts.get(i));
                try {
                    byte[] e1 = CryptoEngine.rsaEncrypt(newPub, dataKey);
                    byte[] wrapped = CryptoEngine.aesEncrypt(new SecretKeySpec(mk, "AES"), e1);
                    try {
                        ContentValues v = new ContentValues();
                        v.put("data_key_ct", wrapped);
                        db.update("entries", v, "id=?", new String[]{String.valueOf(ids.get(i))});
                    } finally {
                        CryptoEngine.wipe(e1, wrapped);
                    }
                } finally {
                    CryptoEngine.wipe(dataKey);
                }
            }
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    /** 解密网站名：优先 site_ct（v2），空则退回 site 明文列（v1 遗留） */
    private String decryptSite(Cursor c, SecretKeySpec key) throws Exception {
        byte[] siteCt = c.getBlob(c.getColumnIndexOrThrow("site_ct"));
        if (siteCt != null && siteCt.length > 0) {
            return unstr(CryptoEngine.aesDecrypt(key, siteCt));
        }
        return c.getString(c.getColumnIndexOrThrow("site"));
    }

    /**
     * v1 遗留数据迁移：把 site 明文列加密写入 site_ct，并清空明文列。
     * 幂等操作，解锁后调用一次即可（MainActivity.onResume）。
     */
    public void migrateLegacySites(byte[] mk) throws Exception {
        SQLiteDatabase db = getWritableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT id, site, data_key_ct FROM entries WHERE site IS NOT NULL AND site != ''", null)) {
            while (c.moveToNext()) {
                try {
                    long id = c.getLong(0);
                    String legacy = c.getString(1);
                    byte[] dataKey = KeyManager.unwrapDataKey(mk, c.getBlob(2));
                    try {
                        SecretKeySpec key = new SecretKeySpec(dataKey, "AES");
                        ContentValues v = new ContentValues();
                        v.put("site_ct", CryptoEngine.aesEncrypt(key, str(legacy)));
                        v.put("site", "");
                        db.update("entries", v, "id=?", new String[]{String.valueOf(id)});
                    } finally {
                        CryptoEngine.wipe(dataKey);
                    }
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static byte[] str(String s) {
        return s == null ? new byte[0] : s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    private static String unstr(byte[] b) {
        return new String(b, java.nio.charset.StandardCharsets.UTF_8);
    }
}
