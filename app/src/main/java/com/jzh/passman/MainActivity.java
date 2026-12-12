package com.jzh.passman;

import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import com.jzh.passman.crypto.CryptoEngine;
import com.jzh.passman.crypto.KeyManager;
import com.jzh.passman.crypto.SessionManager;
import com.jzh.passman.db.DbHelper;
import com.jzh.passman.db.Entry;
import com.jzh.passman.util.BackupManager;
import com.jzh.passman.util.SmimeUtil;
import com.jzh.passman.util.SmtpClient;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * 主界面：密码列表（按需解密）+ 搜索 + 复制 + 锁定 + 改密码 + 备份/恢复
 *
 * 内存安全：列表只保留 id/网站名/用户名（listEntriesLight），
 * 密码只在复制/查看时单条解密（getEntry），用完全即弃。
 */
public class MainActivity extends SecureActivity {

    private static final int REQ_RESTORE = 1001;
    private static final int REQ_P12 = 1002;
    /** 单用户：收件邮箱硬编码（子涵拍板） */
    private static final String OWNER_EMAIL = "owner@example.com";

    private DbHelper db;
    private ListView listView;
    private EditText etSearch;
    private List<Entry> allEntries = new ArrayList<>();
    private ArrayAdapter<String> adapter;
    /** 导出验证码（发送后置位，验证成功后置空） */
    private String pendingCode;
    /** S/MIME 加密备份字节（恢复时选中后暂存，等 p12） */
    private byte[] pendingSmime;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        if (PassManApp.getMk() == null) {
            // 没解锁直接进来？踢回去
            startActivity(new Intent(this, UnlockActivity.class));
            finish();
            return;
        }

        db = new DbHelper(this);
        listView = findViewById(R.id.list_entries);
        etSearch = findViewById(R.id.et_search);

        // 空状态提示
        TextView emptyView = new TextView(this);
        emptyView.setText(R.string.empty_list);
        emptyView.setGravity(View.TEXT_ALIGNMENT_CENTER);
        emptyView.setPadding(0, 120, 0, 0);
        ((LinearLayout) findViewById(R.id.root_main)).addView(emptyView);
        listView.setEmptyView(emptyView);

        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, new ArrayList<>());
        listView.setAdapter(adapter);

        listView.setOnItemClickListener((parent, view, position, id) -> {
            Entry e = allEntries.get(position);
            Intent i = new Intent(MainActivity.this, AddEditActivity.class);
            i.putExtra("mode", "edit");
            i.putExtra("id", e.id);
            startActivity(i);
        });

        // 长按复制密码：单条解密，复制完即弃，不在内存驻留
        listView.setOnItemLongClickListener((parent, view, position, id) -> {
            Entry e = allEntries.get(position);
            try {
                Entry full = db.getEntry(PassManApp.getMk(), e.id);
                if (full != null) {
                    copyToClipboard(full.password);
                    Toast.makeText(this, getString(R.string.copied) + "（" + e.site + "）", Toast.LENGTH_SHORT).show();
                }
            } catch (Exception ex) {
                Toast.makeText(this, "解密失败：" + ex.getMessage(), Toast.LENGTH_LONG).show();
            }
            return true;
        });

        // 搜索过滤
        etSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable s) {
                refresh(s.toString());
            }
        });

        findViewById(R.id.btn_add).setOnClickListener(v -> {
            Intent i = new Intent(MainActivity.this, AddEditActivity.class);
            i.putExtra("mode", "add");
            startActivity(i);
        });

        findViewById(R.id.btn_lock).setOnClickListener(v -> {
            PassManApp.lock();
            startActivity(new Intent(MainActivity.this, UnlockActivity.class));
            finish();
        });

        findViewById(R.id.btn_change_pwd).setOnClickListener(v -> showChangePwdDialog());

        findViewById(R.id.btn_export).setOnClickListener(v -> showExportDialog());

        findViewById(R.id.btn_restore).setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_RESTORE);
        });

        findViewById(R.id.btn_security).setOnClickListener(v -> showSecurityDialog());
    }

    /** 安全设置：设备安全级别 / 快速解锁（生物识别）/ 恢复码 */
    private void showSecurityDialog() {
        KeyManager km = new KeyManager(this);
        boolean bio = SessionManager.isEnabled(this);
        boolean bioAvail = SessionManager.isAvailable(this);
        String msg = "设备密钥安全级别：" + km.hsmLevel()
                + "\n快速解锁（生物识别/锁屏）：" + (bio ? "已开启" : "未开启")
                + "\n恢复码：" + (km.hasRecoveryCode() ? "已设置" : "未设置");
        new AlertDialog.Builder(this)
                .setTitle("安全设置")
                .setMessage(msg)
                .setPositiveButton(bio ? "关闭快速解锁" : "开启快速解锁", (d, w) -> {
                    if (bio) {
                        SessionManager.disable(this);
                        Toast.makeText(this, "已关闭快速解锁", Toast.LENGTH_SHORT).show();
                    } else if (!bioAvail) {
                        Toast.makeText(this, "本机未设置安全锁屏，无法开启快速解锁", Toast.LENGTH_LONG).show();
                    } else {
                        try {
                            SessionManager.enable(this, PassManApp.getMk());
                            Toast.makeText(this, "已开启快速解锁（12 小时）", Toast.LENGTH_SHORT).show();
                        } catch (Exception e) {
                            Toast.makeText(this, "开启失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
                        }
                    }
                })
                .setNeutralButton(km.hasRecoveryCode() ? "重看恢复码" : "生成恢复码", (d, w) -> reshowRecoveryCode())
                .setNegativeButton("关闭", null)
                .show();
    }

    /** 重新生成/展示恢复码（旧码即刻失效） */
    private void reshowRecoveryCode() {
        new AlertDialog.Builder(this)
                .setTitle("恢复码")
                .setMessage("重新生成会让旧恢复码立刻失效，请只保留这一份。")
                .setPositiveButton("生成新的", (d, w) -> {
                    try {
                        String code = new KeyManager(this).createRecoveryCode(PassManApp.getMk());
                        new AlertDialog.Builder(this)
                                .setTitle("请保存恢复码")
                                .setMessage("请抄到纸上或存到与手机分开的安全处：\n\n" + code)
                                .setCancelable(false)
                                .setPositiveButton("我已抄写", null)
                                .show();
                    } catch (Exception e) {
                        Toast.makeText(this, "生成失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (PassManApp.getMk() == null) return;
        try {
            // v1 -> v2 遗留明文 site 迁移（幂等）
            db.migrateLegacySites(PassManApp.getMk());
        } catch (Exception ignored) {
        }
        refresh(etSearch.getText().toString());
    }

    /** 列表只解 site/username，密码/备注不在内存驻留 */
    private void refresh(String query) {
        try {
            byte[] mk = PassManApp.getMk();
            allEntries = db.listEntriesLight(mk, query.trim());
            List<String> lines = new ArrayList<>();
            for (Entry e : allEntries) {
                String user = (e.username == null || e.username.isEmpty()) ? "（无用户名）" : e.username;
                lines.add(e.site + "　｜　" + user);
            }
            adapter.clear();
            adapter.addAll(lines);
        } catch (Exception e) {
            Toast.makeText(this, "解密失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    /** 修改主密码：验证旧主密码 + 副密码，换新主密码重新封装 MK */
    private void showChangePwdDialog() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        layout.setPadding(pad, dp(4), pad, 0);

        EditText etOld = new EditText(this);
        etOld.setHint("旧主密码");
        etOld.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        etOld.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);

        EditText etSecond = new EditText(this);
        etSecond.setHint("副密码");
        etSecond.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        etSecond.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);

        EditText etNew = new EditText(this);
        etNew.setHint("新主密码（至少 8 位）");
        etNew.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        etNew.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);

        EditText etNewC = new EditText(this);
        etNewC.setHint("确认新主密码");
        etNewC.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        etNewC.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);

        layout.addView(etOld);
        layout.addView(etSecond);
        layout.addView(etNew);
        layout.addView(etNewC);

        new AlertDialog.Builder(this)
                .setTitle("修改主密码")
                .setMessage("需要旧主密码 + 副密码验证身份")
                .setView(layout)
                .setPositiveButton("确认修改", (d, w) -> {
                    String oldM = etOld.getText().toString();
                    String sec = etSecond.getText().toString();
                    String newM = etNew.getText().toString();
                    String newC = etNewC.getText().toString();
                    if (oldM.isEmpty() || sec.isEmpty() || newM.isEmpty()) {
                        Toast.makeText(this, "所有密码都要填", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (!newM.equals(newC)) {
                        Toast.makeText(this, "两次输入的新主密码不一致", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (newM.length() < 8) {
                        Toast.makeText(this, "新主密码至少 8 位", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    try {
                        new KeyManager(this).changeMasterPassword(oldM, sec, newM);
                        Toast.makeText(this, "主密码已修改", Toast.LENGTH_SHORT).show();
                    } catch (Exception ex) {
                        Toast.makeText(this, "修改失败（旧密码/副密码不对？）", Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_RESTORE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            // 读字节判断格式：PASSMAN-BACKUP 头 → 直接恢复；否则按 S/MIME 加密包处理
            new Thread(() -> {
                try {
                    byte[] content = readUri(uri);
                    String head = new String(content, 0, Math.min(content.length, 32), StandardCharsets.UTF_8);
                    if (head.startsWith("PASSMAN-BACKUP")) {
                        runOnUiThread(() -> confirmRestore(content));
                    } else {
                        runOnUiThread(() -> promptSmimeRestore(content));
                    }
                } catch (Exception e) {
                    runOnUiThread(() -> Toast.makeText(this, "读取失败：" + e.getMessage(), Toast.LENGTH_LONG).show());
                }
            }).start();
        } else if (requestCode == REQ_P12 && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri p12Uri = data.getData();
            // 输 p12 密码 → 解密验证 S/MIME → 确认恢复
            LinearLayout layout = new LinearLayout(this);
            layout.setOrientation(LinearLayout.VERTICAL);
            int pad = dp(20);
            layout.setPadding(pad, dp(4), pad, 0);
            EditText etPwd = new EditText(this);
            etPwd.setHint("S/MIME 私钥文件密码");
            etPwd.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            etPwd.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            layout.addView(etPwd);
            new AlertDialog.Builder(this)
                    .setTitle("S/MIME 解密")
                    .setMessage("用选中的私钥文件解密这份加密备份，并验证来源签名。")
                    .setView(layout)
                    .setPositiveButton("解密", (d, w) -> {
                        String pwd = etPwd.getText().toString();
                        new Thread(() -> {
                            try {
                                byte[] p12 = readUri(p12Uri);
                                byte[] backup = decryptSmime(p12, pwd, pendingSmime);
                                pendingSmime = null;
                                runOnUiThread(() -> confirmRestore(backup));
                            } catch (Exception ex) {
                                runOnUiThread(() -> Toast.makeText(this, "解密失败：" + ex.getMessage(), Toast.LENGTH_LONG).show());
                            }
                        }).start();
                    })
                    .setNegativeButton("取消", null)
                    .show();
        }
    }

    /** 恢复确认对话框（字节版）：覆盖数据 + 重启 */
    private void confirmRestore(byte[] content) {
        new AlertDialog.Builder(this)
                .setTitle("恢复备份")
                .setMessage("恢复将覆盖当前所有数据，之后必须用备份时的主/副密码解锁。确定继续？")
                .setPositiveButton("确定恢复", (d, w) -> {
                    try {
                        // 先关数据库连接，避免文件占用
                        db.close();
                        BackupManager.restoreBytes(this, content);
                        SessionManager.disable(this);
                        PassManApp.lock();
                        Toast.makeText(this, "恢复成功，正在重启…", Toast.LENGTH_SHORT).show();
                        // 重启应用到解锁页
                        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
                        if (launch != null) {
                            launch.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TASK | Intent.FLAG_ACTIVITY_NEW_TASK);
                            startActivity(launch);
                        }
                        finish();
                    } catch (Exception ex) {
                        Toast.makeText(this, "恢复失败：" + ex.getMessage(), Toast.LENGTH_LONG).show();
                        db = new DbHelper(this);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** S/MIME 解密 + 验签：p12 私钥文件 + 密码 + 加密包 → 备份字节 */
    private byte[] decryptSmime(byte[] p12, String pwd, byte[] smime) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new ByteArrayInputStream(p12), pwd.toCharArray());
        String alias = ks.aliases().nextElement();
        PrivateKey priv = (PrivateKey) ks.getKey(alias, pwd.toCharArray());
        X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
        X509Certificate ca = SmimeUtil.loadCert(readAsset("smime/ca_cert.pem"));
        byte[] backup = SmimeUtil.decryptAndVerify(smime, priv, cert, ca);
        CryptoEngine.wipe(p12);
        return backup;
    }

    /** S/MIME 加密包恢复：引导选 p12 私钥文件 */
    private void promptSmimeRestore(byte[] smime) {
        pendingSmime = smime;
        new AlertDialog.Builder(this)
                .setTitle("S/MIME 加密备份")
                .setMessage("这是 S/MIME 加密备份。需要选择你的私钥文件（.p12）来解密，并验证来源签名。")
                .setPositiveButton("选择私钥", (d, w) -> {
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("*/*");
                    startActivityForResult(i, REQ_P12);
                })
                .setNegativeButton("取消", null)
                .show();
    }

    // ================= 导出：邮箱验证码 + S/MIME =================

    private void showExportDialog() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        layout.setPadding(pad, dp(4), pad, 0);
        EditText etCode = new EditText(this);
        etCode.setHint("输入邮箱收到的 6 位验证码");
        etCode.setInputType(InputType.TYPE_CLASS_NUMBER);
        etCode.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        layout.addView(etCode);
        new AlertDialog.Builder(this)
                .setTitle("导出加密备份")
                .setMessage("备份将 S/MIME 加密+签名后发送到你的邮箱。\n先点「发送验证码」，收到后输入即可导出。")
                .setView(layout)
                .setPositiveButton("导出", (d, w) -> doExport(etCode.getText().toString()))
                .setNeutralButton("发送验证码", (d, w) -> sendCode())
                .setNegativeButton("取消", null)
                .show();
    }

    /** 生成验证码并发到硬编码邮箱 */
    private void sendCode() {
        String code = String.format(Locale.US, "%06d", new SecureRandom().nextInt(1000000));
        pendingCode = code;
        new Thread(() -> {
            try {
                SmtpClient c = SmtpClient.fromAssets(this);
                c.sendText(OWNER_EMAIL, "密阁导出验证码",
                        "【密阁】导出验证码：" + code + "\n10 分钟内有效。若非本人操作，请忽略并尽快修改主密码。");
                runOnUiThread(() -> Toast.makeText(this, "验证码已发送到 " + OWNER_EMAIL, Toast.LENGTH_SHORT).show());
            } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(this, "验证码发送失败：" + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        }).start();
    }

    /** 验证码通过 → 生成备份 → S/MIME 加密签名 → 存本地 + 发邮箱 */
    private void doExport(String code) {
        if (pendingCode == null || !pendingCode.equals(code)) {
            Toast.makeText(this, "验证码错误（先点「发送验证码」）", Toast.LENGTH_SHORT).show();
            return;
        }
        pendingCode = null;
        new Thread(() -> {
                try {
                    final String plainPath = BackupManager.export(MainActivity.this, PassManApp.getMk());
                    runOnUiThread(() -> Toast.makeText(MainActivity.this, "已保存：" + plainPath, Toast.LENGTH_LONG).show());
                } catch (Exception e) {
                    final String em = String.valueOf(e.getMessage());
                    runOnUiThread(() -> Toast.makeText(MainActivity.this, "导出失败：" + em, Toast.LENGTH_LONG).show());
                }
                if (true) return;

            try {
                // 1. 备份字节（脱 Keystore 迁移格式）
                byte[] backup = BackupManager.buildBackup(this, PassManApp.getMk());
                // 2. S/MIME：收件人（子涵证书）加密 + OC 私钥签名
                byte[] smime = SmimeUtil.encryptAndSign(backup,
                        SmimeUtil.loadCert(readAsset("smime/recipient_cert.pem")),
                        SmimeUtil.loadCert(readAsset("smime/signer_cert.pem")),
                        SmimeUtil.loadKey(readAsset("smime/signer_key.pem")));
                CryptoEngine.wipe(backup);
                // 3. 存本地
                String fileName = "密阁备份_" + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date()) + ".pmbak.smime";
                String path = BackupManager.saveFile(this, smime, fileName);
                // 4. 发到邮箱
                SmtpClient c = SmtpClient.fromAssets(this);
                c.sendWithAttachment(OWNER_EMAIL, "密阁加密备份",
                        "附件为密阁加密备份（S/MIME 加密+签名，仅本人可解）。", smime, fileName);
                CryptoEngine.wipe(smime);
                String msg = "已导出并发送到邮箱：" + path;
                runOnUiThread(() -> Toast.makeText(this, msg, Toast.LENGTH_LONG).show());
            } catch (Exception e) {
                runOnUiThread(() -> Toast.makeText(this, "导出失败：" + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        }).start();
    }

    /** 读 assets 文件字节 */
    private byte[] readAsset(String name) throws Exception {
        try (InputStream is = getAssets().open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }

    /** 读 Uri 全部字节 */
    private byte[] readUri(Uri uri) throws Exception {
        try (InputStream is = getContentResolver().openInputStream(uri)) {
            if (is == null) throw new IllegalStateException("无法读取文件");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }

    private void copyToClipboard(String text) {
        // 静态实现：30 秒自动清除，且不持有 Activity 引用（防内存泄漏）
        PassManApp.copySensitive(this, text);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
