package com.jzh.passman;

import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.text.TextUtils;
import android.widget.Button;
import android.widget.EditText;
import android.widget.Toast;

import com.jzh.passman.crypto.KeyManager;
import com.jzh.passman.db.DbHelper;
import com.jzh.passman.db.Entry;
import com.jzh.passman.util.PasswordGenerator;

import java.security.PublicKey;

/**
 * 添加/编辑页：条目表单 + 生成强密码 + 复制 + 删除
 */
public class AddEditActivity extends SecureActivity {

    private DbHelper db;
    private long editId = -1;
    private EditText etSite, etUsername, etPassword, etNote, etLength;
    private Button btnDelete, btnTogglePwd;
    private final PasswordGenerator generator = new PasswordGenerator();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_add_edit);

        if (PassManApp.getMk() == null) {
            startActivity(new Intent(this, UnlockActivity.class));
            finish();
            return;
        }

        db = new DbHelper(this);
        etSite = findViewById(R.id.et_site);
        etUsername = findViewById(R.id.et_username);
        etPassword = findViewById(R.id.et_password);
        etNote = findViewById(R.id.et_note);
        etLength = findViewById(R.id.et_length);
        btnDelete = findViewById(R.id.btn_delete);
        btnTogglePwd = findViewById(R.id.btn_toggle_pwd);

        String mode = getIntent().getStringExtra("mode");
        if ("edit".equals(mode)) {
            editId = getIntent().getLongExtra("id", -1);
            btnDelete.setVisibility(Button.VISIBLE);
            loadEntry(editId);
        }

        // 显示/隐藏密码：默认隐藏，手动按“显示”才亮出明文
        btnTogglePwd.setOnClickListener(v -> {
            int sel = etPassword.getSelectionStart();
            boolean showing = etPassword.getInputType() == (InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
            if (showing) {
                etPassword.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
                btnTogglePwd.setText(R.string.btn_show_pwd);
            } else {
                etPassword.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
                btnTogglePwd.setText(R.string.btn_hide_pwd);
            }
            if (sel >= 0) etPassword.setSelection(Math.min(sel, etPassword.getText().length()));
        });

        findViewById(R.id.btn_generate).setOnClickListener(v -> {
            // 密码框里已有内容时，先确认，防止误触覆盖原密码
            String existing = etPassword.getText().toString();
            if (!TextUtils.isEmpty(existing)) {
                new AlertDialog.Builder(this)
                        .setTitle(R.string.btn_generate)
                        .setMessage(R.string.confirm_overwrite_pwd)
                        .setPositiveButton(R.string.btn_overwrite_yes, (d, w) -> doGenerate())
                        .setNegativeButton(R.string.cancel, null)
                        .show();
            } else {
                doGenerate();
            }
        });

        findViewById(R.id.btn_copy).setOnClickListener(v -> {
            String pwd = etPassword.getText().toString();
            if (!TextUtils.isEmpty(pwd)) {
                copyToClipboard(pwd);
                Toast.makeText(this, R.string.copied, Toast.LENGTH_SHORT).show();
            }
        });

        findViewById(R.id.btn_save).setOnClickListener(v -> saveEntry());

        btnDelete.setOnClickListener(v -> confirmDelete());
    }

    private void doGenerate() {
        int len = 16;
        try {
            len = Integer.parseInt(etLength.getText().toString().trim());
        } catch (NumberFormatException ignored) {
        }
        if (len < 4) len = 4;
        if (len > 64) len = 64;
        etLength.setText(String.valueOf(len));
        String pwd = generator.generate(len, true, true, true);
        etPassword.setText(pwd);
        copyToClipboard(pwd);
        Toast.makeText(this, "已生成 " + len + " 位强密码并复制", Toast.LENGTH_SHORT).show();
    }

    private void loadEntry(long id) {
        try {
            byte[] mk = PassManApp.getMk();
            Entry e = db.getEntry(mk, id);
            if (e != null) {
                etSite.setText(e.site);
                etUsername.setText(e.username);
                etPassword.setText(e.password);
                etNote.setText(e.note);
            }
        } catch (Exception e) {
            Toast.makeText(this, "读取失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void saveEntry() {
        String site = etSite.getText().toString().trim();
        if (TextUtils.isEmpty(site)) {
            Toast.makeText(this, R.string.error_site_empty, Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            PublicKey pub = KeyManager.getKeystorePublicKey();
            byte[] mk = PassManApp.getMk();
            Entry e = new Entry();
            e.id = editId;
            e.site = site;
            e.username = etUsername.getText().toString();
            e.password = etPassword.getText().toString();
            e.note = etNote.getText().toString();

            if (editId > 0) {
                db.updateEntry(mk, pub, e);
            } else {
                db.addEntry(mk, pub, e);
            }
            finish();
        } catch (Exception ex) {
            Toast.makeText(this, "保存失败：" + ex.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void confirmDelete() {
        new AlertDialog.Builder(this)
                .setMessage(R.string.confirm_delete)
                .setPositiveButton("删除", (d, w) -> {
                    db.deleteEntry(editId);
                    Toast.makeText(this, R.string.deleted, Toast.LENGTH_SHORT).show();
                    finish();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void copyToClipboard(String text) {
        // 静态实现：30 秒自动清除，且不持有 Activity 引用（防内存泄漏）
        PassManApp.copySensitive(this, text);
    }
}
