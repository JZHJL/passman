package com.jzh.passman;

import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.TextUtils;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import com.jzh.passman.crypto.CryptoEngine;
import com.jzh.passman.crypto.KeyManager;
import com.jzh.passman.crypto.SessionManager;

/**
 * 解锁页（2.1）：
 * - 首次运行 = 设置主/副密码，并展示一次性恢复码
 * - 之后 = 主/副密码解锁；若已启用，可用指纹/人脸/锁屏凭证快速解锁
 * - 忘记密码时可用恢复码解锁（同设备自救）
 */
public class UnlockActivity extends SecureActivity {

    private KeyManager keyManager;
    private EditText etMaster, etMasterConfirm, etSecond, etSecondConfirm;
    private Button btnUnlock, btnBiometric, btnRecovery;
    private TextView tvError, tvSetupHint;

    private static final int MAX_FAILS = 5;
    private static final long LOCK_MS = 30_000;
    private static final String GUARD_PREFS = "unlock_guard";
    private static final String K_FAILS = "fail_count";
    private static final String K_LOCK_UNTIL = "lock_until";
    private SharedPreferences guardPrefs;
    private int failCount = 0;
    private long lockUntil = 0;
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
        btnBiometric = findViewById(R.id.btn_biometric);
        btnRecovery = findViewById(R.id.btn_recovery);
        tvError = findViewById(R.id.tv_error);
        tvSetupHint = findViewById(R.id.tv_setup_hint);

        guardPrefs = getSharedPreferences(GUARD_PREFS, MODE_PRIVATE);
        failCount = guardPrefs.getInt(K_FAILS, 0);
        lockUntil = guardPrefs.getLong(K_LOCK_UNTIL, 0);
        long remain = lockUntil - System.currentTimeMillis();
        if (remain > 0) {
            btnUnlock.setEnabled(false);
            handler.postDelayed(() -> btnUnlock.setEnabled(true), remain);
        }

        boolean firstRun = !keyManager.isInitialized();
        if (firstRun) {
            tvSetupHint.setText(R.string.setup_title);
            etMasterConfirm.setVisibility(View.VISIBLE);
            etSecondConfirm.setVisibility(View.VISIBLE);
            btnUnlock.setText(R.string.btn_create);
        } else {
            // 已初始化：按能力显示生物识别 / 恢复码入口
            if (SessionManager.isEnabled(this)) {
                btnBiometric.setVisibility(View.VISIBLE);
                btnBiometric.setOnClickListener(v -> doBiometric());
            }
            if (keyManager.hasRecoveryCode()) {
                btnRecovery.setVisibility(View.VISIBLE);
                btnRecovery.setOnClickListener(v -> showRecoveryDialog());
            }
            // 有会话就自动弹一次人脸/指纹
            if (SessionManager.isEnabled(this) && System.currentTimeMillis() >= lockUntil) {
                handler.postDelayed(this::doBiometric, 300);
            }
        }

        btnUnlock.setOnClickListener(v -> {
            if (keyManager.isInitialized()) {
                doUnlock();
            } else {
                doCreate();
            }
        });
    }

    /** 首次设置：校验主/副密码一致性 + 长度，生成密钥对，展示恢复码 */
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
        String recoveryCode;
        try {
            recoveryCode = keyManager.init(master, second);
        } catch (Exception e) {
            showError("初始化失败：" + e.getMessage());
            return;
        }
        try {
            PassManApp.setMk(keyManager.unlock(master, second));
            clearInputs();
        } catch (Exception e) {
            showError("保险库已创建，请重新输入密码解锁");
            return;
        }
        showRecoveryCodeDialog(recoveryCode, this::goMain);
    }

    /** 解锁：主+副密码解封 MK */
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
            PassManApp.setMk(keyManager.unlock(master, second));
            failCount = 0;
            guardPrefs.edit().putInt(K_FAILS, 0).putLong(K_LOCK_UNTIL, 0).apply();
            clearInputs();
            maybeOfferBiometric();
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

    /** 密码解锁成功后：若可用且未启用，询问是否开启生物识别快速解锁 */
    private void maybeOfferBiometric() {
        if (SessionManager.isEnabled(this) || !SessionManager.isAvailable(this)) {
            goMain();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("开启快速解锁？")
                .setMessage("已支持强生物识别 / 锁屏密码。开启后 12 小时内可用指纹或人脸解锁，"
                        + "不用每次输主、副两个密码。主/副密码仍是冷启动与恢复的根，不会失效。")
                .setPositiveButton("开启", (d, w) -> {
                    try {
                        SessionManager.enable(this, PassManApp.getMk());
                        Toast.makeText(this, "已开启快速解锁", Toast.LENGTH_SHORT).show();
                    } catch (Exception e) {
                        Toast.makeText(this, "开启失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                    goMain();
                })
                .setNegativeButton("暂不", (d, w) -> goMain())
                .show();
    }

    /** 锁屏凭证 / 指纹解锁 */
    private void doBiometric() {
        Intent i = SessionManager.confirmIntent(this);
        if (i == null) {
            Toast.makeText(this, "本机未设置安全锁屏", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            startActivityForResult(i, SessionManager.REQ_CREDENTIAL);
        } catch (Exception e) {
            // 静默回退到密码框
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == SessionManager.REQ_CREDENTIAL && resultCode == RESULT_OK) {
            try {
                PassManApp.setMk(SessionManager.decryptAfterAuth(this));
                clearInputs();
                goMain();
            } catch (Exception e) {
                showError("会话密钥已过期，请用主/副密码解锁");
            }
        }
    }

    /** 恢复码解锁 */
    private void showRecoveryDialog() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad / 4, pad, 0);
        EditText et = new EditText(this);
        et.setHint("恢复码（含 - 分隔）");
        et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        et.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        layout.addView(et);
        new AlertDialog.Builder(this)
                .setTitle("用恢复码解锁")
                .setMessage("输入创建保险库时保存的恢复码。仅能恢复本机数据，"
                        + "换机恢复请用加密备份 + 私钥文件。")
                .setView(layout)
                .setPositiveButton("解锁", (d, w) -> {
                    try {
                        byte[] mk = keyManager.unlockWithRecoveryCode(et.getText().toString());
                        PassManApp.setMk(mk);
                        clearInputs();
                        Toast.makeText(this, "已用恢复码解锁", Toast.LENGTH_SHORT).show();
                        goMain();
                    } catch (Exception e) {
                        Toast.makeText(this, "恢复码不正确", Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 展示恢复码（一次性），确认后回调 */
    private void showRecoveryCodeDialog(String code, Runnable onDone) {
        new AlertDialog.Builder(this)
                .setTitle("请保存你的恢复码")
                .setMessage("这是唯一一次完整显示。请抄到纸上或存到与手机分开的安全处。\n\n"
                        + code + "\n\n忘记主/副密码时，用它在本机解锁。")
                .setCancelable(false)
                .setPositiveButton("我已抄写", (d, w) -> onDone.run())
                .show();
    }

    private void clearInputs() {
        if (etMaster != null) etMaster.getText().clear();
        if (etSecond != null) etSecond.getText().clear();
        if (etMasterConfirm != null) etMasterConfirm.getText().clear();
        if (etSecondConfirm != null) etSecondConfirm.getText().clear();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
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
