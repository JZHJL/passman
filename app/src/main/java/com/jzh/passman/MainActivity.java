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

import com.jzh.passman.crypto.KeyManager;
import com.jzh.passman.db.DbHelper;
import com.jzh.passman.db.Entry;
import com.jzh.passman.util.BackupManager;

import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.List;

/**
 * 主界面：密码列表（按需解密）+ 搜索 + 复制 + 锁定 + 改密码 + 备份/恢复
 *
 * 内存安全：列表只保留 id/网站名/用户名（listEntriesLight），
 * 密码只在复制/查看时单条解密（getEntry），用完全即弃。
 */
public class MainActivity extends SecureActivity {

    private static final int REQ_RESTORE = 1001;

    private DbHelper db;
    private ListView listView;
    private EditText etSearch;
    private List<Entry> allEntries = new ArrayList<>();
    private ArrayAdapter<String> adapter;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        if (PassManApp.getPrivateKey() == null) {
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
                Entry full = db.getEntry(PassManApp.getPrivateKey(), e.id);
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

        findViewById(R.id.btn_export).setOnClickListener(v -> {
            try {
                String msg = BackupManager.export(this);
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            } catch (Exception ex) {
                Toast.makeText(this, "导出失败：" + ex.getMessage(), Toast.LENGTH_LONG).show();
            }
        });

        findViewById(R.id.btn_restore).setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_RESTORE);
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (PassManApp.getPrivateKey() == null) return;
        try {
            // v1 -> v2 遗留明文 site 迁移（幂等）
            db.migrateLegacySites(PassManApp.getPrivateKey());
        } catch (Exception ignored) {
        }
        refresh(etSearch.getText().toString());
    }

    /** 列表只解 site/username，密码/备注不在内存驻留 */
    private void refresh(String query) {
        try {
            PrivateKey priv = PassManApp.getPrivateKey();
            allEntries = db.listEntriesLight(priv, query.trim());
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

    /** 修改主密码：验证旧主密码 + 副密码，换新主密码重新封装私钥 */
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
            new AlertDialog.Builder(this)
                    .setTitle("恢复备份")
                    .setMessage("恢复将覆盖当前所有数据，之后必须用备份时的主/副密码解锁。确定继续？")
                    .setPositiveButton("确定恢复", (d, w) -> {
                        try {
                            // 先关数据库连接，避免文件占用
                            db.close();
                            BackupManager.restore(this, uri);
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
    }

    private void copyToClipboard(String text) {
        // 静态实现：30 秒自动清除，且不持有 Activity 引用（防内存泄漏）
        PassManApp.copySensitive(this, text);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
