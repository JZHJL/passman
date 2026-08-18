package com.jzh.passman;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import com.jzh.passman.crypto.KeyManager;

/**
 * 解锁页：首次运行 = 设置主/副密码；之后 = 解锁
 */
public class UnlockActivity extends SecureActivity {

    private KeyManager keyManager;
    private EditText etMaster, etMasterConfirm, etSecond, etSecondConfirm;
    private Button btnUnlock;
    private TextView tvError, tvSetupHint;

    private static final int MAX_FAILS = 5;
    private static final long LOCK_MS = 30_000;
    // 限流状态落盘：杀进程/重启后计数不归零，防止无限试密码
    private static final String GUARD_PREFS = "unlock_guard";
    private static final String K_FAILS = "fail_count";
    private static final String K_LOCK_UNTIL = "lock_until";
    private SharedPreferences guardPrefs;
    private int failCount = 0;
    private long lockUntil = 0;
    /** 实例 Handler：配合 onDestroy 移除回调，防止延迟任务持有 Activity */
    private final Handler handler = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_unlock);

        keyManager = new KeyManager(this);
        etMaster = findViewById(R.id.et_master);
        etMasterConfirm = findViewById(R.id.et_master_confirm);
        etSecond = findViewById(R.id.et_second);
        etSecondConfirm = findViewById(R.id.et_second_confirm);
        btnUnlock = findViewById(R.id.btn_unlock);
        tvError = findViewById(R.id.tv_error);
        tvSetupHint = findViewById(R.id.tv_setup_hint);

        // 从持久化恢复限流状态（杀进程/重启后依然生效）
        guardPrefs = getSharedPreferences(GUARD_PREFS, MODE_PRIVATE);
        failCount = guardPrefs.getInt(K_FAILS, 0);
        lockUntil = guardPrefs.getLong(K_LOCK_UNTIL, 0);
        long remain = lockUntil - System.currentTimeMillis();
        if (remain > 0) {
            // 还在锁定期：UI 禁用 + 逻辑拒绝（doUnlock 里的 lockUntil 检查是最后一道）
            btnUnlock.setEnabled(false);
            handler.postDelayed(() -> btnUnlock.setEnabled(true), remain);
        }

        boolean firstRun = !keyManager.isInitialized();
        if (firstRun) {
            tvSetupHint.setText(R.string.setup_title);
            etMasterConfirm.setVisibility(View.VISIBLE);
            etSecondConfirm.setVisibility(View.VISIBLE);
            btnUnlock.setText(R.string.btn_create);
        }

        btnUnlock.setOnClickListener(v -> {
            if (keyManager.isInitialized()) {
                doUnlock();
            } else {
                doCreate();
            }
        });
    }

    /** 首次设置：校验主/副密码一致性 + 长度，然后生成密钥对 */
    private void doCreate() {
        String master = etMaster.getText().toString();
        String confirm = etMasterConfirm.getText().toString();
        String second = etSecond.getText().toString();
        String secondConfirm = etSecondConfirm.getText().toString();

        if (!master.equals(confirm)) {
            showError(getString(R.string.error_pwd_mismatch));
            return;
        }
        if (!second.equals(secondConfirm)) {
            showError(getString(R.string.error_second_mismatch));
            return;
        }
        if (master.equals(second)) {
            showError(getString(R.string.error_pwd_same));
            return;
        }
        if (master.length() < 8 || second.length() < 8) {
            showError(getString(R.string.error_pwd_short));
            return;
        }
        try {
            keyManager.init(master, second);
        } catch (Exception e) {
            showError("初始化失败：" + e.getMessage());
            return;
        }
        // 创建成功，直接用主副密码解锁（理论必然成功）
        try {
            PassManApp.setPrivateKey(keyManager.unlock(master, second));
            goMain();
        } catch (Exception e) {
            // 极不可能：密钥已写入但解封失败，让用户回到解锁页重新输入
            showError("保险库已创建，请重新输入密码解锁");
        }
    }

    /** 解锁：主+副密码解封私钥 */
    private void doUnlock() {
        long now = System.currentTimeMillis();
        if (now < lockUntil) {
            showError(getString(R.string.error_locked, (lockUntil - now) / 1000));
            return;
        }
        String master = etMaster.getText().toString();
        String second = etSecond.getText().toString();
        if (TextUtils.isEmpty(master) || TextUtils.isEmpty(second)) {
            showError(getString(R.string.error_wrong_pwd));
            return;
        }
        try {
            PassManApp.setPrivateKey(keyManager.unlock(master, second));
            failCount = 0;
            guardPrefs.edit().putInt(K_FAILS, 0).putLong(K_LOCK_UNTIL, 0).apply();
            goMain();
        } catch (Exception e) {
            failCount++;
            if (failCount >= MAX_FAILS) {
                lockUntil = now + LOCK_MS;
                failCount = 0;
                guardPrefs.edit().putInt(K_FAILS, failCount).putLong(K_LOCK_UNTIL, lockUntil).apply();
                btnUnlock.setEnabled(false);
                showError(getString(R.string.error_locked, LOCK_MS / 1000));
                handler.postDelayed(() -> btnUnlock.setEnabled(true), LOCK_MS);
            } else {
                guardPrefs.edit().putInt(K_FAILS, failCount).apply();
                showError(getString(R.string.error_wrong_pwd) + "（剩余 " + (MAX_FAILS - failCount) + " 次机会）");
            }
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        // 移除所有延迟回调：解锁页销毁后不再持有 Activity 引用
        handler.removeCallbacksAndMessages(null);
    }

    private void showError(String msg) {
        tvError.setText(msg);
        tvError.setVisibility(View.VISIBLE);
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    private void goMain() {
        startActivity(new Intent(this, MainActivity.class));
        finish();
    }
}
