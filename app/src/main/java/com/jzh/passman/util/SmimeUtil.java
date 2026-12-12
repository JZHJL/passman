package com.jzh.passman.util;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.RecipientId;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.RecipientInformationStore;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationStore;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientId;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.Store;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collection;

/**
 * S/MIME 加密 + 签名（CMS 标准格式，可用任何 S/MIME 客户端处理）：
 *
 * 结构：EnvelopedData( SignedData( 备份文件 ) )
 *   - 加密：接收方公钥证书（接收方 owner@example.com）→ 只有其私钥可解
 *   - 签名：发送方私钥（发送方 sender@example.com）→ 接收方用 OC CA 验证来源
 *
 * 用途：
 *   encryptAndSign —— 导出备份：先签名后加密
 *   decryptAndVerify —— 恢复备份：先解密后验签（需要子涵私钥 p12）
 */
public class SmimeUtil {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    /** 先签名后加密，输出标准 CMS EnvelopedData 字节 */
    public static byte[] encryptAndSign(byte[] data,
                                        X509Certificate recipientCert,
                                        X509Certificate signerCert,
                                        PrivateKey signerKey) throws Exception {
        // 1. 签名（内容内嵌）
        CMSSignedDataGenerator sigGen = new CMSSignedDataGenerator();
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider("BC").build(signerKey);
        sigGen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build())
                .build(signer, signerCert));
        sigGen.addCertificate(new JcaX509CertificateHolder(signerCert));
        CMSSignedData signed = sigGen.generate(new CMSProcessableByteArray(data), false);
        byte[] signedBytes = signed.getEncoded();

        // 2. 加密
        CMSEnvelopedDataGenerator envGen = new CMSEnvelopedDataGenerator();
        envGen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(recipientCert)
                .setProvider("BC"));
        CMSEnvelopedData ed = envGen.generate(new CMSProcessableByteArray(signedBytes),
                new JceCMSContentEncryptorBuilder(org.bouncycastle.cms.CMSAlgorithm.AES256_CBC)
                        .setProvider("BC").build());
        return ed.getEncoded();
    }

    /**
     * 解密 + 验证签名。
     * @param privKey 接收方私钥（子涵）
     * @param privCert 接收方证书（子涵）
     * @param trustAnchor 信任的 CA 根证书（OC S/MIME CA，验证发送方签名链）
     */
    public static byte[] decryptAndVerify(byte[] smime,
                                          PrivateKey privKey,
                                          X509Certificate privCert,
                                          X509Certificate trustAnchor) throws Exception {
        // 1. 解密
        CMSEnvelopedData ed = new CMSEnvelopedData(smime);
        RecipientId rid = new JceKeyTransRecipientId(privCert);
        RecipientInformationStore ris = ed.getRecipientInfos();
        RecipientInformation ri = ris.get(rid);
        if (ri == null) throw new SecurityException("不是发给该证书的密文（证书不匹配？）");
        byte[] signedBytes = ri.getContent(new JceKeyTransEnvelopedRecipient(privKey).setProvider("BC"));

        // 2. 验证签名
        CMSSignedData signed = new CMSSignedData(signedBytes);
        SignerInformationStore signers = signed.getSignerInfos();
        if (signers.size() == 0) throw new SecurityException("备份无签名，来源不可信");
        Store certStore = signed.getCertificates();
        boolean verified = false;
        for (Object o : signers.getSigners()) {
            SignerInformation si = (SignerInformation) o;
            Collection matches = certStore.getMatches(si.getSID());
            for (Object m : matches) {
                X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC")
                        .getCertificate((X509CertificateHolder) m);
                cert.verify(trustAnchor.getPublicKey());
                if (si.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(cert))) {
                    verified = true;
                }
            }
        }
        if (!verified) throw new SecurityException("签名验证失败（备份被篡改或来源不可信）");
        return (byte[]) signed.getSignedContent().getContent();
    }

    // ================= 证书/密钥加载 =================

    public static X509Certificate loadCert(byte[] pem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(pem));
    }

    /** 加载 PKCS#8 PEM 私钥（-----BEGIN PRIVATE KEY-----） */
    public static PrivateKey loadKey(byte[] pem) throws Exception {
        String s = new String(pem, StandardCharsets.UTF_8);
        s = s.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(s);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }
}
