package com.jzh.passman.util;

import android.content.Context;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.util.Properties;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * 轻量 SMTP 客户端（手写协议，零第三方依赖）：
 * smtp.163.com:465 SSL + AUTH LOGIN。
 * 凭据从 assets/smtp_config.properties 读取 —— 单用户场景（子涵拍板硬编码）。
 *
 * 用途：① 导出验证码邮件 ② 发送 S/MIME 加密签名备份附件。
 */
public class SmtpClient {

    private final String host;
    private final int port;
    private final String user;
    private final String pass;
    private final String from;

    public SmtpClient(String host, int port, String user, String pass, String from) {
        this.host = host;
        this.port = port;
        this.user = user;
        this.pass = pass;
        this.from = from;
    }

    /** 从 assets 配置加载（smtp_config.properties） */
    public static SmtpClient fromAssets(Context ctx) throws Exception {
        Properties p = new Properties();
        p.load(ctx.getAssets().open("smtp_config.properties"));
        return new SmtpClient(
                p.getProperty("smtp_host"),
                Integer.parseInt(p.getProperty("smtp_port")),
                p.getProperty("smtp_user"),
                p.getProperty("smtp_pass"),
                p.getProperty("smtp_from"));
    }

    /** 纯文本邮件（验证码等） */
    public void sendText(String to, String subject, String body) throws Exception {
        StringBuilder mime = new StringBuilder();
        mime.append("Content-Type: text/plain; charset=UTF-8\r\n");
        mime.append("Content-Transfer-Encoding: base64\r\n\r\n");
        mime.append(b64(body.getBytes(StandardCharsets.UTF_8))).append("\r\n");
        send(to, subject, mime.toString());
    }

    /** 带附件邮件（S/MIME 加密备份） */
    public void sendWithAttachment(String to, String subject, String textBody,
                                   byte[] attachment, String filename) throws Exception {
        String boundary = "----=_Part_" + System.currentTimeMillis();
        StringBuilder mime = new StringBuilder();
        mime.append("Content-Type: multipart/mixed; boundary=\"").append(boundary).append("\"\r\n\r\n");
        mime.append("--").append(boundary).append("\r\n");
        mime.append("Content-Type: text/plain; charset=UTF-8\r\n");
        mime.append("Content-Transfer-Encoding: base64\r\n\r\n");
        mime.append(b64(textBody.getBytes(StandardCharsets.UTF_8))).append("\r\n");
        mime.append("--").append(boundary).append("\r\n");
        mime.append("Content-Type: application/octet-stream; name=\"").append(filename).append("\"\r\n");
        mime.append("Content-Disposition: attachment; filename=\"").append(filename).append("\"\r\n");
        mime.append("Content-Transfer-Encoding: base64\r\n\r\n");
        mime.append(b64(attachment)).append("\r\n");
        mime.append("--").append(boundary).append("--\r\n");
        send(to, subject, mime.toString());
    }

    private void send(String to, String subject, String mimeBody) throws Exception {
        SSLSocket sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
        sock.connect(new InetSocketAddress(host, port), 15000);
        sock.setSoTimeout(15000);
        try {
            BufferedReader r = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            OutputStream w = sock.getOutputStream();
            expect(r, "220");
            cmd(w, r, "EHLO oc-passman", "250");
            cmd(w, r, "AUTH LOGIN", "334");
            cmd(w, r, b64(user.getBytes(StandardCharsets.UTF_8)), "334");
            cmd(w, r, b64(pass.getBytes(StandardCharsets.UTF_8)), "235");
            cmd(w, r, "MAIL FROM:<" + from + ">", "250");
            cmd(w, r, "RCPT TO:<" + to + ">", "250");
            cmd(w, r, "DATA", "354");

            StringBuilder msg = new StringBuilder();
            msg.append("From: ").append(from).append("\r\n");
            msg.append("To: ").append(to).append("\r\n");
            msg.append("Subject: =?UTF-8?B?").append(b64(subject.getBytes(StandardCharsets.UTF_8))).append("?=\r\n");
            msg.append("Date: ").append(new SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss Z", Locale.US).format(new Date())).append("\r\n");
            msg.append("MIME-Version: 1.0\r\n");
            msg.append(mimeBody);
            // 正文里行首的 "." 需转义（base64 内容不会出现，防御性处理）
            String data = msg.toString().replace("\r\n.", "\r\n..");
            w.write((data + "\r\n.\r\n").getBytes(StandardCharsets.UTF_8));
            w.flush();
            expect(r, "250");
            cmd(w, r, "QUIT", "221");
        } finally {
            try { sock.close(); } catch (Exception ignored) {}
        }
    }

    private void cmd(OutputStream w, BufferedReader r, String line, String expectCode) throws Exception {
        w.write((line + "\r\n").getBytes(StandardCharsets.UTF_8));
        w.flush();
        expect(r, expectCode);
    }

    private void expect(BufferedReader r, String code) throws Exception {
        String line;
        while ((line = r.readLine()) != null) {
            if (line.length() >= 3 && line.startsWith(code) && line.charAt(3) == ' ') return;
            if (line.length() >= 3 && line.startsWith(code) && line.charAt(3) == '-') continue;
            throw new java.io.IOException("SMTP 期望 " + code + "，实际：" + line);
        }
        throw new java.io.IOException("SMTP 连接中断");
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }
}
