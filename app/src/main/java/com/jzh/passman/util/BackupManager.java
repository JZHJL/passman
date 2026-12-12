package com.jzh.passman.util;

import android.content.ContentValues;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;

import com.jzh.passman.crypto.CryptoEngine;
import com.jzh.passman.crypto.KeyManager;
import com.jzh.passman.db.DbHelper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import javax.crypto.spec.SecretKeySpec;

/**
 * 备份/恢复（v2 格式，PASSMAN-BACKUP-2）：
 *
 * 导出：把正式库复制为「迁移库」——data_key_ct 剥掉 Keystore 依赖层
 *       （RSA-OAEP 层去掉，改为 AES-GCM(MK, dataKey)），其余密文列原样。
 *       备份文件 = 纯密码保护（MK 由主/副密码解出），不依赖任何设备。
 * 恢复：换机/重装后 → 新设备生成新 Keystore 密钥对 → 写入备份的密钥封装
 *       → 覆盖数据库（迁移库）→ 重启解锁后条目首次访问时自动升级回
 *       v2 双因子格式（惰性升级，见 DbHelper.unwrapAndUpgrade）。
 *
 * 兼容：PASSMAN-BACKUP-1（v1 老备份）仍可恢复 —— 写回 v1 密钥数据，
 *       重启解锁时自动触发 1.0→2.0 整体迁移。
 */
public class BackupManager {

    private static final String HEADER_V2 = "PASSMAN-BACKUP-2";
    private static final String HEADER_V1 = "PASSMAN-BACKUP-1";
    private static final String DB_MARK = "---DB---";
    private static final String PREFS_NAME = "passman_keys";

    /** 导出备份到公共下载目录（API 29+ 走 MediaStore，老版本走应用外部目录）
     * 保留兼容入口：直接生成并保存。新流程走 buildBackup + S/MIME 加密。 */
    public static String export(Context ctx, byte[] mk) throws Exception {
        byte[] content = buildBackup(ctx, mk);
        return saveFile(ctx, content, "密阁备份_" + ts() + ".pmbak");
    }

    /** 生成备份字节（迁移库格式，脱 Keystore 依赖，纯密码保护） */
    public static byte[] buildBackup(Context ctx, byte[] mk) throws Exception {
        SharedPreferences prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String pub = prefs.getString("public_key_v2", "");
        String wrapped = prefs.getString("wrapped_mk", "");
        String sm = prefs.getString("salt_master", "");
        String ss = prefs.getString("salt_second", "");
        int it = prefs.getInt("iterations", 0);
        if (wrapped.isEmpty() || sm.isEmpty() || ss.isEmpty() || pub.isEmpty() || it <= 0) {
            throw new IllegalStateException("密钥数据不完整，无法备份");
        }
        if (mk == null) throw new IllegalStateException("未解锁，无法导出备份");

        // 1. 构造迁移库：逐行拷贝，data_key_ct 脱壳为 AES-GCM(MK, dataKey)
        File tmp = File.createTempFile("passman_bak", ".db", ctx.getCacheDir());
        try {
            SQLiteDatabase out = SQLiteDatabase.openOrCreateDatabase(tmp, null);
            try {
                out.execSQL("CREATE TABLE entries (" +
                        "id INTEGER PRIMARY KEY AUTOINCREMENT," +
                        "site TEXT NOT NULL DEFAULT ''," +
                        "site_ct BLOB," +
                        "username_ct BLOB NOT NULL," +
                        "password_ct BLOB NOT NULL," +
                        "note_ct BLOB," +
                        "data_key_ct BLOB NOT NULL," +
                        "created_at INTEGER," +
                        "updated_at INTEGER)");
                DbHelper db = new DbHelper(ctx);
                try (Cursor c = db.getReadableDatabase().rawQuery("SELECT * FROM entries", null)) {
                    while (c.moveToNext()) {
                        byte[] dkCt = c.getBlob(c.getColumnIndexOrThrow("data_key_ct"));
                        byte[] dk = KeyManager.unwrapDataKey(mk, dkCt);
                        byte[] migCt;
                        try {
                            migCt = CryptoEngine.aesEncrypt(new SecretKeySpec(mk, "AES"), dk);
                        } finally {
                            CryptoEngine.wipe(dk);
                        }
                        try {
                            ContentValues v = new ContentValues();
                            v.put("id", c.getLong(c.getColumnIndexOrThrow("id")));
                            v.put("site", c.getString(c.getColumnIndexOrThrow("site")));
                            v.put("site_ct", c.getBlob(c.getColumnIndexOrThrow("site_ct")));
                            v.put("username_ct", c.getBlob(c.getColumnIndexOrThrow("username_ct")));
                            v.put("password_ct", c.getBlob(c.getColumnIndexOrThrow("password_ct")));
                            v.put("note_ct", c.getBlob(c.getColumnIndexOrThrow("note_ct")));
                            v.put("data_key_ct", migCt);
                            v.put("created_at", c.getLong(c.getColumnIndexOrThrow("created_at")));
                            v.put("updated_at", c.getLong(c.getColumnIndexOrThrow("updated_at")));
                            out.insert("entries", null, v);
                        } finally {
                            CryptoEngine.wipe(migCt);
                        }
                    }
                }
            } finally {
                out.close();
            }

            // 2. 打包
            byte[] dbBytes = readAll(new FileInputStream(tmp));
            StringBuilder sb = new StringBuilder();
            sb.append(HEADER_V2).append('\n');
            sb.append("public_key=").append(pub).append('\n');
            sb.append("wrapped_mk=").append(wrapped).append('\n');
            sb.append("salt_master=").append(sm).append('\n');
            sb.append("salt_second=").append(ss).append('\n');
            sb.append("iterations=").append(it).append('\n');
            sb.append(DB_MARK).append('\n');
            sb.append(Base64.encodeToString(dbBytes, Base64.NO_WRAP));
            byte[] content = sb.toString().getBytes(StandardCharsets.UTF_8);
            CryptoEngine.wipe(dbBytes);
            return content;
        } finally {
            if (tmp.exists()) tmp.delete();
        }
    }

    /** 写文件到下载目录（API 29+ 走 MediaStore），返回展示路径 */
    public static String saveFile(Context ctx, byte[] content, String fileName) throws Exception {
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.MediaColumns.DISPLAY_NAME, fileName);
            cv.put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream");
            cv.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/密阁备份");
            Uri uri = ctx.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            if (uri == null) throw new IllegalStateException("无法写入下载目录");
            try (OutputStream os = ctx.getContentResolver().openOutputStream(uri)) {
                if (os == null) throw new IllegalStateException("无法打开输出流");
                os.write(content);
            }
            return "下载/密阁备份/" + fileName;
        } else {
            File dir = new File(ctx.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "密阁备份");
            if (dir == null) throw new IllegalStateException("外部存储不可用");
            if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("无法创建备份目录");
            File f = new File(dir, fileName);
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write(content);
            }
            return f.getAbsolutePath();
        }
    }

    private static String ts() {
        return new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
    }

    /**
     * 恢复备份：解析 .pmbak，重置 Keystore 密钥对 + 覆盖密钥数据与数据库。
     * 调用前调用方必须先 close 数据库连接（避免文件占用）。
     * 恢复后需要重启应用解锁（v2 备份的条目会在首次访问时自动升级）。
     */
    public static void restore(Context ctx, Uri uri) throws Exception {
        byte[] content;
        try (InputStream is = ctx.getContentResolver().openInputStream(uri)) {
            if (is == null) throw new IllegalStateException("无法读取所选文件");
            content = readAll(is);
        }
        restoreBytes(ctx, content);
    }

    /** 恢复备份（字节版）：S/MIME 解密后得到备份字节，走这里 */
    public static void restoreBytes(Context ctx, byte[] content) throws Exception {
        String text = new String(content, StandardCharsets.UTF_8);
        int dbIdx = text.indexOf(DB_MARK);
        String header;
        boolean v2;
        if (text.startsWith(HEADER_V2) && dbIdx > 0) {
            header = HEADER_V2;
            v2 = true;
        } else if (text.startsWith(HEADER_V1) && dbIdx > 0) {
            header = HEADER_V1;
            v2 = false;
        } else {
            throw new IllegalStateException("不是有效的密阁备份文件");
        }
        String head = text.substring(0, dbIdx);
        String dbB64 = text.substring(dbIdx + DB_MARK.length()).trim();

        String pub = null, wrapped = null, sm = null, ss = null;
        int it = 0;
        for (String line : head.split("\n")) {
            if (line.isEmpty()) continue;
            int eq = line.indexOf('=');
            if (eq < 0) continue;
            String k = line.substring(0, eq);
            String v = line.substring(eq + 1);
            switch (k) {
                case "public_key": pub = v; break;
                case "wrapped_private": if (!v2) wrapped = v; break;
                case "wrapped_mk": if (v2) wrapped = v; break;
                case "salt_master": sm = v; break;
                case "salt_second": ss = v; break;
                case "iterations": it = Integer.parseInt(v); break;
                default: break;
            }
        }
        if (pub == null || wrapped == null || sm == null || ss == null || it <= 0) {
            throw new IllegalStateException("备份文件内容不完整");
        }
        byte[] dbBytes = Base64.decode(dbB64, Base64.NO_WRAP);
        if (dbBytes.length == 0) throw new IllegalStateException("备份文件无数据");

        // v2 备份：重置 Keystore 密钥对（新设备的），条目解锁后惰性升级
        if (v2) {
            KeyManager.resetKeystoreKeyPair();
        }

        // 写回密钥数据（恢复场景用 commit 确保落盘）
        SharedPreferences.Editor ed = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit();
        ed.putInt("iterations", it)
                .putString("salt_master", sm)
                .putString("salt_second", ss);
        if (v2) {
            ed.putString("schema", "v2")
                    .putString("public_key_v2", pub)
                    .putString("wrapped_mk", wrapped)
                    .remove("wrapped_private")
                    .remove("public_key")
                    .remove("rec_wrapped_mk")
                    .remove("rec_salt");
        } else {
            // v1 老备份：写回旧键，重启解锁时自动 1.0→2.0 迁移
            ed.remove("public_key_v2")
                    .remove("wrapped_mk")
                    .remove("schema")
                    .remove("rec_wrapped_mk")
                    .remove("rec_salt")
                    .putString("public_key", pub)
                    .putString("wrapped_private", wrapped);
        }
        if (!ed.commit()) throw new IllegalStateException("密钥写入失败");

        // 写回数据库文件
        File dbFile = ctx.getDatabasePath("passman.db");
        try (FileOutputStream fos = new FileOutputStream(dbFile)) {
            fos.write(dbBytes);
        }
        CryptoEngine.wipe(dbBytes);
    }

    private static byte[] readAll(InputStream is) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
        return bos.toByteArray();
    }
}
