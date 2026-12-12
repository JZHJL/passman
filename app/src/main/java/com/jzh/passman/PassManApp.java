package com.jzh.passman;

import android.app.Activity;
import android.app.Application;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import java.util.Arrays;

/**
 * 应用全局：解锁后主密钥 MK 的字节放这里（内存）。
 * MK 是 32 字节可擦除数组 —— 锁定 = Arrays.fill 填零 + 置空，
 * 堆里不残留明文（这是 v2 相对 v1 的关键改进：v1 的 RSA 私钥对象擦不掉）。
 *
 * 自动锁：整个应用切到后台超过 AUTO_LOCK_MS 未回来，自动锁定并回解锁页
 * （按应用整体判断，而不是单个界面 —— 在添加/编辑页停留多久都不算“挂后台”）
 */
public class PassManApp extends Application {

    /** 后台停留超过 1 分钟再回来，需要重新输密码 */
    private static final long AUTO_LOCK_MS = 60_000;

    /** 解锁后的主密钥 MK（v2）。null = 未解锁/已锁定 */
    private static byte[] mkBytes;
    /** 进入后台的时刻，-1 = 当前在前台 */
    private static long backgroundSince = -1;
    /** 供静态 lock() 清理剪贴板用 */
    private static Context appContext;
    /** 全局静态 Handler：剪贴板延迟清除用，避免匿名 Runnable 持有 Activity（内存泄漏） */
    private static final Handler sHandler = new Handler(Looper.getMainLooper());
    /** 复制后自动清除的延迟（毫秒） */
    private static final long CLIP_CLEAR_MS = 30_000;

    @Override
    public void onCreate() {
        super.onCreate();
        appContext = getApplicationContext();
        registerActivityLifecycleCallbacks(new ActivityLifecycleCallbacks() {
            private int started = 0;

            @Override
            public void onActivityStarted(Activity activity) {
                // started 0 -> 1 表示整个应用从后台回到前台
                if (started == 0 && backgroundSince > 0
                        && System.currentTimeMillis() - backgroundSince > AUTO_LOCK_MS) {
                    lock();
                    backgroundSince = -1; // 防止解锁页启动时再次触发
                    Intent i = new Intent(PassManApp.this, UnlockActivity.class);
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                    startActivity(i);
                }
                started++;
            }

            @Override
            public void onActivityStopped(Activity activity) {
                started--;
                if (started <= 0) {
                    started = 0;
                    backgroundSince = System.currentTimeMillis();
                }
            }

            @Override public void onActivityCreated(Activity a, Bundle s) {}
            @Override public void onActivityResumed(Activity a) {}
            @Override public void onActivityPaused(Activity a) {}
            @Override public void onActivitySaveInstanceState(Activity a, Bundle s) {}
            @Override public void onActivityDestroyed(Activity a) {}
        });
    }

    /** 解锁成功后设置 MK（持有 byte[] 引用，锁定时可填零擦除） */
    public static void setMk(byte[] mk) {
        mkBytes = mk;
    }

    /** 当前 MK 字节；null = 未解锁。调用方用完不要存引用 */
    public static byte[] getMk() {
        return mkBytes;
    }

    /** 锁定：MK 填零擦除 + 置空，清剪贴板 */
    public static void lock() {
        if (mkBytes != null) {
            Arrays.fill(mkBytes, (byte) 0);
            mkBytes = null;
        }
        clearPassmanClipboard();
    }

    /** 锁定/自动锁时，清掉剪贴板里我们复制的密码（带 passman 标记才清，不误删其他内容） */
    private static void clearPassmanClipboard() {
        if (appContext == null) return;
        try {
            ClipboardManager cm = (ClipboardManager) appContext.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip()) {
                ClipData clip = cm.getPrimaryClip();
                if (clip != null && "passman".equals(clip.getDescription().getLabel())) {
                    cm.setPrimaryClip(ClipData.newPlainText("", ""));
                }
            }
        } catch (Exception ignored) {
        }
    }

    /**
     * 复制敏感内容到剪贴板，30 秒后若仍是这份内容则自动清除。
     * 静态方法：回调只捕获 ApplicationContext 和 ClipboardManager（系统服务），
     * 不持有 Activity，避免退出界面后 Runnable 延迟释放导致的内存泄漏。
     */
    public static void copySensitive(Context ctx, String text) {
        ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("passman", text));
        final Context app = ctx.getApplicationContext();
        sHandler.postDelayed(() -> {
            try {
                if (cm.hasPrimaryClip()) {
                    ClipData cur = cm.getPrimaryClip();
                    if (cur != null && cur.getItemCount() > 0
                            && text.equals(cur.getItemAt(0).coerceToText(app).toString())) {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""));
                    }
                }
            } catch (Exception ignored) {
            }
        }, CLIP_CLEAR_MS);
    }
}
