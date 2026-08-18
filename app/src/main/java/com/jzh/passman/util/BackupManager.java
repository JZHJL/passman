package com.jzh.passman.util;

import android.content.ContentValues;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;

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

/**
 * 备份/恢复：
 * 备份 = 数据库文件（全密文）+ 密钥封装（prefs 里的盐/封装私钥/迭代数），
 * 打包成 .pmbak 单文件。备份文件本身全密文，丢了也没人能解开（没有主/副密码）。
 *
 * 格式：PASSMAN-BACKUP-1 头 + 键值行 + ---DB--- + base64(数据库文件)
 */
public class BackupManager {

    private static final String HEADER = "PASSMAN-BACKUP-1";
    private static final String DB_MARK = "---DB---";
    private static final String PREFS_NAME = "passman_keys";

    /** 导出备份到公共下载目录（API 29+ 走 MediaStore，老版本走应用外部目录） */
    public static String export(Context ctx) throws Exception {
        SharedPreferences prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String pub = prefs.getString("public_key", "");
        String wrapped = prefs.getString("wrapped_private", "");
        String sm = prefs.getString("salt_master", "");
        String ss = prefs.getString("salt_second", "");
        int it = prefs.getInt("iterations", 0);
        if (wrapped.isEmpty() || sm.isEmpty() || ss.isEmpty() || pub.isEmpty() || it <= 0) {
            throw new IllegalStateException("密钥数据不完整，无法备份");
        }
        File dbFile = ctx.getDatabasePath("passman.db");
        if (!dbFile.exists()) throw new IllegalStateException("数据库文件不存在");
        byte[] dbBytes = readAll(new FileInputStream(dbFile));

        StringBuilder sb = new StringBuilder();
        sb.append(HEADER).append('\n');
        sb.append("public_key=").append(pub).append('\n');
        sb.append("wrapped_private=").append(wrapped).append('\n');
        sb.append("salt_master=").append(sm).append('\n');
        sb.append("salt_second=").append(ss).append('\n');
        sb.append("iterations=").append(it).append('\n');
        sb.append(DB_MARK).append('\n');
        sb.append(Base64.encodeToString(dbBytes, Base64.NO_WRAP));
        byte[] content = sb.toString().getBytes(StandardCharsets.UTF_8);

        String ts = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        String fileName = "密阁备份_" + ts + ".pmbak";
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
            return "已导出：下载/密阁备份/" + fileName;
        } else {
            File dir = new File(ctx.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "密阁备份");
            if (dir == null) throw new IllegalStateException("外部存储不可用");
            if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("无法创建备份目录");
            File f = new File(dir, fileName);
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write(content);
            }
            return "已导出：" + f.getAbsolutePath();
        }
    }

    /**
     * 恢复备份：解析 .pmbak，覆盖 prefs 密钥数据和数据库文件。
     * 调用前调用方必须先 close 数据库连接（避免文件占用）。
     * 恢复后需要重启应用，并用备份时的主/副密码解锁。
     */
    public static void restore(Context ctx, Uri uri) throws Exception {
        byte[] content;
        try (InputStream is = ctx.getContentResolver().openInputStream(uri)) {
            if (is == null) throw new IllegalStateException("无法读取所选文件");
            content = readAll(is);
        }
        String text = new String(content, StandardCharsets.UTF_8);
        int dbIdx = text.indexOf(DB_MARK);
        if (!text.startsWith(HEADER) || dbIdx < 0) {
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
                case "wrapped_private": wrapped = v; break;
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

        // 写回密钥数据（恢复场景用 commit 确保落盘）
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
                .putString("public_key", pub)
                .putString("wrapped_private", wrapped)
                .putString("salt_master", sm)
                .putString("salt_second", ss)
                .putInt("iterations", it)
                .commit();
        // 写回数据库文件
        File dbFile = ctx.getDatabasePath("passman.db");
        try (FileOutputStream fos = new FileOutputStream(dbFile)) {
            fos.write(dbBytes);
        }
    }

    private static byte[] readAll(InputStream is) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
        return bos.toByteArray();
    }
}
