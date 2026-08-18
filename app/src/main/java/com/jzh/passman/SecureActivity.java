package com.jzh.passman;

import android.app.Activity;
import android.os.Bundle;
import android.view.WindowManager;

/**
 * 安全基类：FLAG_SECURE —— 禁止截屏，后台任务切换器里预览显示为空白，
 * 防止他人通过“最近任务”看到密码界面内容。
 *
 * 自动锁（应用挂后台超时）逻辑在 PassManApp 里统一处理，见 onActivityStarted。
 */
public abstract class SecureActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        super.onCreate(savedInstanceState);
    }
}
