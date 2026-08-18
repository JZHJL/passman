package com.jzh.passman.db;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import com.jzh.passman.crypto.CryptoEngine;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import javax.crypto.spec.SecretKeySpec;

/**
 * 数据库：SQLite 全密文存储，绝不落明文
 *
 * 每条目加密结构：
 *   site_ct      = AES-GCM(数据密钥, 网站名)   ← v2 起 site 也加密（v1 明文列 site 保留做迁移）
 *   data_key_ct  = RSA-OAEP(公钥, 随机256位数据密钥)
 *   username_ct  = AES-GCM(数据密钥, 用户名)
 *   password_ct  = AES-GCM(数据密钥, 密码)
 *   note_ct      = AES-GCM(数据密钥, 备注)
 *
 * 安全策略：列表只解密 site/username（listEntriesLight），
 * 密码/备注按需单条解密（getEntry），内存里不驻留全部明文，
 * 即使被恶意读取也只泄露正在看的那一条。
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

    /** 新增条目：内部完成加密 */
    public long addEntry(PublicKey pub, Entry e) throws Exception {
        byte[] dataKey = new byte[32];
        new SecureRandom().nextBytes(dataKey);
        SecretKeySpec key = new SecretKeySpec(dataKey, "AES");

        ContentValues v = new ContentValues();
        v.put("site", "");
        v.put("site_ct", CryptoEngine.aesEncrypt(key, str(e.site)));
        v.put("username_ct", CryptoEngine.aesEncrypt(key, str(e.username)));
        v.put("password_ct", CryptoEngine.aesEncrypt(key, str(e.password)));
        v.put("note_ct", CryptoEngine.aesEncrypt(key, str(e.note)));
        v.put("data_key_ct", CryptoEngine.rsaEncrypt(pub, dataKey));
        v.put("created_at", e.createdAt);
        v.put("updated_at", e.updatedAt);
        return getWritableDatabase().insert("entries", null, v);
    }

    /** 更新条目：重新生成数据密钥加密（旧密钥作废） */
    public boolean updateEntry(PublicKey pub, Entry e) throws Exception {
        byte[] dataKey = new byte[32];
        new SecureRandom().nextBytes(dataKey);
        SecretKeySpec key = new SecretKeySpec(dataKey, "AES");

        ContentValues v = new ContentValues();
        v.put("site", "");
        v.put("site_ct", CryptoEngine.aesEncrypt(key, str(e.site)));
        v.put("username_ct", CryptoEngine.aesEncrypt(key, str(e.username)));
        v.put("password_ct", CryptoEngine.aesEncrypt(key, str(e.password)));
        v.put("note_ct", CryptoEngine.aesEncrypt(key, str(e.note)));
        v.put("data_key_ct", CryptoEngine.rsaEncrypt(pub, dataKey));
        v.put("updated_at", System.currentTimeMillis());
        return getWritableDatabase().update("entries", v, "id=?", new String[]{String.valueOf(e.id)}) > 0;
    }

    public boolean deleteEntry(long id) {
        return getWritableDatabase().delete("entries", "id=?", new String[]{String.valueOf(id)}) > 0;
    }

    /**
     * 轻量列表：只解 site/username，密码/备注不解密（保持 null）。
     * 内存里只有 id + 网站名 + 用户名，敏感内容按需单条取。
     */
    public List<Entry> listEntriesLight(PrivateKey priv, String query) throws Exception {
        List<Entry> list = new ArrayList<>();
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT id, site, site_ct, username_ct, data_key_ct FROM entries ORDER BY updated_at DESC", null)) {
            while (c.moveToNext()) {
                try {
                    byte[] dataKey = CryptoEngine.rsaDecrypt(priv, c.getBlob(c.getColumnIndexOrThrow("data_key_ct")));
                    SecretKeySpec key = new SecretKeySpec(dataKey, "AES");
                    Entry e = new Entry();
                    e.id = c.getLong(c.getColumnIndexOrThrow("id"));
                    e.site = decryptSite(c, key);
                    e.username = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("username_ct"))));
                    list.add(e);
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
    public Entry getEntry(PrivateKey priv, long id) throws Exception {
        try (Cursor c = getReadableDatabase().rawQuery(
                "SELECT * FROM entries WHERE id=?", new String[]{String.valueOf(id)})) {
            if (c.moveToFirst()) return readEntry(c, priv);
        }
        return null;
    }

    /** 从游标读一行并完整解密 */
    private Entry readEntry(Cursor c, PrivateKey priv) throws Exception {
        byte[] dataKeyCt = c.getBlob(c.getColumnIndexOrThrow("data_key_ct"));
        byte[] dataKey = CryptoEngine.rsaDecrypt(priv, dataKeyCt);
        SecretKeySpec key = new SecretKeySpec(dataKey, "AES");

        Entry e = new Entry();
        e.id = c.getLong(c.getColumnIndexOrThrow("id"));
        e.site = decryptSite(c, key);
        e.username = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("username_ct"))));
        e.password = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("password_ct"))));
        e.note = unstr(CryptoEngine.aesDecrypt(key, c.getBlob(c.getColumnIndexOrThrow("note_ct"))));
        e.createdAt = c.getLong(c.getColumnIndexOrThrow("created_at"));
        e.updatedAt = c.getLong(c.getColumnIndexOrThrow("updated_at"));
        return e;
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
    public void migrateLegacySites(PrivateKey priv) throws Exception {
        SQLiteDatabase db = getWritableDatabase();
        try (Cursor c = db.rawQuery(
                "SELECT id, site, data_key_ct FROM entries WHERE site IS NOT NULL AND site != ''", null)) {
            while (c.moveToNext()) {
                try {
                    long id = c.getLong(0);
                    String legacy = c.getString(1);
                    byte[] dataKey = CryptoEngine.rsaDecrypt(priv, c.getBlob(2));
                    SecretKeySpec key = new SecretKeySpec(dataKey, "AES");
                    ContentValues v = new ContentValues();
                    v.put("site_ct", CryptoEngine.aesEncrypt(key, str(legacy)));
                    v.put("site", "");
                    db.update("entries", v, "id=?", new String[]{String.valueOf(id)});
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
