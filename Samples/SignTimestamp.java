import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.gm.GMObjectIdentifiers;
import org.bouncycastle.asn1.tsp.TimeStampResp;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.CollectionStore;

/** 仅供样本生成脚本在隔离的临时目录中使用。 */
public final class SignTimestamp {
    private static final String PROVIDER = "BC";

    /** 使用一次性 SM2 测试材料签发，分别生成标准 CMS 和国密 SignedData 两种封装。 */
    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        byte[] encoded = Files.readAllBytes(Path.of("tsa.pk8"));
        PrivateKey key = KeyFactory.getInstance("EC", PROVIDER).generatePrivate(new PKCS8EncodedKeySpec(encoded));
        X509CertificateHolder cert = new X509CertificateHolder(Files.readAllBytes(Path.of("tsa.der")));
        TimeStampRequest request = new TimeStampRequest(Files.readAllBytes(Path.of(args[0])));
        boolean gm = args.length > 2 && "gm".equals(args[2]);
        SignerInfoGenerator signer = gm ? gmSigner(key, cert)
                : new JcaSimpleSignerInfoGeneratorBuilder().setProvider(PROVIDER).build("SM3withSM2", key, cert);
        DigestCalculator calculator = new JcaDigestCalculatorProviderBuilder().setProvider(PROVIDER)
                .build().get(new AlgorithmIdentifier(GMObjectIdentifiers.sm3));
        TimeStampTokenGenerator generator = new TimeStampTokenGenerator(
                signer, calculator, new ASN1ObjectIdentifier("1.2.3.4"));
        generator.addCertificates(new CollectionStore<>(List.of(cert)));
        TimeStampResponseGenerator responder = new TimeStampResponseGenerator(generator, TSPAlgorithms.ALLOWED);
        TimeStampResponse response = responder.generateGrantedResponse(request, BigInteger.valueOf(12345), new Date());
        response.validate(request);
        byte[] encodedResponse = response.getEncoded();
        if (gm) {
            TimeStampResp resp = TimeStampResp.getInstance(encodedResponse);
            ContentInfo token = new ContentInfo(new ASN1ObjectIdentifier("1.2.156.10197.6.1.4.2.2"),
                    resp.getTimeStampToken().getContent());
            encodedResponse = new TimeStampResp(resp.getStatus(), token).getEncoded(ASN1Encoding.DER);
        }
        Files.write(Path.of(args[1]), encodedResponse);
    }

    /** 将签名算法标识设为 SM2，摘要标识单独使用 SM3，覆盖服务端常见的分列写法。 */
    private static SignerInfoGenerator gmSigner(PrivateKey key, X509CertificateHolder cert) throws Exception {
        return new JcaSignerInfoGeneratorBuilder(
                new JcaDigestCalculatorProviderBuilder().setProvider(PROVIDER).build(),
                algorithm -> new AlgorithmIdentifier(GMObjectIdentifiers.sm2p256v1, DERNull.INSTANCE))
                .build(new JcaContentSignerBuilder("SM3withSM2").setProvider(PROVIDER).build(key), cert);
    }
}
