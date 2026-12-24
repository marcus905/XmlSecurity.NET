import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.xml.XMLConstants;
import javax.xml.crypto.AlgorithmMethod;
import javax.xml.crypto.KeySelector;
import javax.xml.crypto.KeySelectorException;
import javax.xml.crypto.KeySelectorResult;
import javax.xml.crypto.OctetStreamData;
import javax.xml.crypto.URIReferenceException;
import javax.xml.crypto.XMLCryptoContext;
import javax.xml.crypto.dom.DOMCryptoContext;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyName;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI;
import org.w3c.dom.Element;

class AlgorithmSignatureOracle {
    private static final String MORE = "http://www.w3.org/2001/04/xmldsig-more#";
    private static final String MGF1 = "http://www.w3.org/2007/05/xmldsig-more#";
    private static final String ATTACHMENT = "attachments/algorithms.bin";
    private static final String NS = "urn:xmlsecurity:algorithms";
    private record Case(String label, String method, String key) {}
    private static final List<Case> CASES = List.of(
        new Case("rsa-sha256", MORE + "rsa-sha256", "rsa"),
        new Case("rsa-sha384", MORE + "rsa-sha384", "rsa"),
        new Case("rsa-sha512", MORE + "rsa-sha512", "rsa"),
        new Case("rsa-pss-sha256", MGF1 + "sha256-rsa-MGF1", "rsa"),
        new Case("rsa-pss-sha384", MGF1 + "sha384-rsa-MGF1", "rsa"),
        new Case("rsa-pss-sha512", MGF1 + "sha512-rsa-MGF1", "rsa"),
        new Case("ecdsa-sha256", MORE + "ecdsa-sha256", "secp256r1"),
        new Case("ecdsa-sha384", MORE + "ecdsa-sha384", "secp384r1"),
        new Case("ecdsa-sha512", MORE + "ecdsa-sha512", "secp521r1"));

    public static void main(String[] args) throws Exception {
        if (args.length != 3 || !(args[0].equals("--generate") || args[0].equals("--verify")))
            throw new IllegalArgumentException("Expected --generate or --verify, signatureDirectory, fixtureDirectory");
        var factory = XMLSignatureFactory.getInstance("DOM", new XMLDSigRI());
        Path directory = Path.of(args[1]);
        Path fixtures = Path.of(args[2]);
        byte[] attachment = Files.readAllBytes(fixtures.resolve("detached-payload.bin"));
        if (args[0].equals("--generate"))
            generate(factory, directory, fixtures, attachment);
        for (Case entry : CASES) {
            PublicKey key = loadKey(directory.resolve(entry.key + ".pem"), entry.key);
            verify(factory, directory.resolve(entry.label + ".xml"), entry, key, attachment);
        }
        System.out.println(factory.getProvider() + " verified all nine signature methods and all three digest inputs");
    }

    private static void generate(XMLSignatureFactory factory, Path output, Path fixtures, byte[] attachment) throws Exception {
        Files.createDirectories(output);
        Map<String, KeyPair> keys = new HashMap<>();
        for (Case entry : CASES) {
            if (!keys.containsKey(entry.key)) {
                boolean rsa = entry.key.equals("rsa");
                var generator = KeyPairGenerator.getInstance(rsa ? "RSA" : "EC");
                if (rsa)
                    generator.initialize(2048);
                else
                    generator.initialize(new ECGenParameterSpec(entry.key));
                var key = generator.generateKeyPair();
                keys.put(entry.key, key);
                Files.writeString(output.resolve(entry.key + ".pem"), "-----BEGIN PUBLIC KEY-----\n"
                    + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(key.getPublic().getEncoded())
                    + "\n-----END PUBLIC KEY-----\n");
            }
            var document = parser().newDocumentBuilder().parse(fixtures.resolve("algorithms-unsigned.xml").toFile());
            var references = List.of(
                factory.newReference("", factory.newDigestMethod(DigestMethod.SHA256, null), List.of(
                    factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null),
                    factory.newTransform(CanonicalizationMethod.INCLUSIVE_11, (TransformParameterSpec) null)), null, null),
                factory.newReference("#payload", factory.newDigestMethod(DigestMethod.SHA384, null), List.of(
                    factory.newTransform(CanonicalizationMethod.INCLUSIVE_11, (TransformParameterSpec) null)), null, null),
                factory.newReference(ATTACHMENT, factory.newDigestMethod(DigestMethod.SHA512, null)));
            var canonical = factory.newCanonicalizationMethod(
                CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null);
            var info = factory.newSignedInfo(canonical, factory.newSignatureMethod(entry.method, null), references);
            var keysFactory = factory.getKeyInfoFactory();
            var hint = keysFactory.newKeyInfo(List.of(keysFactory.newKeyName(entry.key)));
            var signing = new DOMSignContext(keys.get(entry.key).getPrivate(), document.getDocumentElement());
            signing.setDefaultNamespacePrefix("ds");
            setContext(factory, signing, document.getDocumentElement(), attachment);
            factory.newXMLSignature(info, hint).sign(signing);
            TransformerFactory.newInstance().newTransformer().transform(new DOMSource(document),
                new StreamResult(output.resolve(entry.label + ".xml").toFile()));
        }
    }

    private static void verify(XMLSignatureFactory factory, Path xml, Case entry, PublicKey key, byte[] attachment)
            throws Exception {
        var document = parser().newDocumentBuilder().parse(xml.toFile());
        var signatures = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (signatures.getLength() != 1)
            throw new IllegalStateException("Expected exactly one Signature");

        var selector = new KeySelector() {
            @Override
            public KeySelectorResult select(KeyInfo info, Purpose purpose, AlgorithmMethod method, XMLCryptoContext context)
                    throws KeySelectorException {
                if (purpose != Purpose.VERIFY || !entry.method.equals(method.getAlgorithm()) ||
                    info == null || info.getContent().size() != 1 ||
                    !(info.getContent().getFirst() instanceof KeyName name) || !entry.key.equals(name.getName()))
                    throw new KeySelectorException("No caller-authorized key for this signature");
                return () -> key;
            }
        };
        var validation = new DOMValidateContext(selector, signatures.item(0));
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        setContext(factory, validation, document.getDocumentElement(), attachment);
        var signature = factory.unmarshalXMLSignature(validation);
        if (!signature.validate(validation))
            throw new IllegalStateException("Invalid signature for " + entry.label);

        var references = signature.getSignedInfo().getReferences();
        var uris = List.of("", "#payload", ATTACHMENT);
        var digests = List.of(DigestMethod.SHA256, DigestMethod.SHA384, DigestMethod.SHA512);
        String payload = "<a:Payload Id=\"payload\">algorithm oracle</a:Payload>";
        var inputs = List.of(
            ("<a:Envelope xmlns:a=\"" + NS + "\">" + payload + "</a:Envelope>").getBytes(StandardCharsets.UTF_8),
            payload.replace("<a:Payload", "<a:Payload xmlns:a=\"" + NS + "\"").getBytes(StandardCharsets.UTF_8),
            attachment);
        if (references.size() != uris.size())
            throw new IllegalStateException("Missing reference in " + entry.label);
        for (int i = 0; i < references.size(); i++) {
            var reference = references.get(i);
            try (var bytes = reference.getDigestInputStream()) {
                if (!uris.get(i).equals(reference.getURI()) ||
                    !digests.get(i).equals(reference.getDigestMethod().getAlgorithm()) ||
                    !Arrays.equals(inputs.get(i), bytes.readAllBytes()))
                    throw new IllegalStateException("Unexpected digest input for " + entry.label + ", " + reference.getURI());
            }
        }
        System.out.println(entry.label + " verified");
    }

    private static void setContext(XMLSignatureFactory factory, DOMCryptoContext context, Element root, byte[] attachment) {
        var payload = (Element) root.getElementsByTagNameNS(NS, "Payload").item(0);
        context.setIdAttributeNS(payload, null, "Id");
        context.setURIDereferencer((reference, cryptoContext) -> {
            String uri = reference.getURI();
            if (ATTACHMENT.equals(uri))
                return new OctetStreamData(new ByteArrayInputStream(attachment), uri, null);
            if ("".equals(uri) || "#payload".equals(uri))
                return factory.getURIDereferencer().dereference(reference, cryptoContext);
            throw new URIReferenceException("Unexpected reference URI");
        });
    }

    private static PublicKey loadKey(Path path, String key) throws Exception {
        String pem = Files.readString(path).replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "");
        return KeyFactory.getInstance(key.equals("rsa") ? "RSA" : "EC").generatePublic(
            new X509EncodedKeySpec(Base64.getMimeDecoder().decode(pem)));
    }

    private static DocumentBuilderFactory parser() throws Exception {
        var parser = DocumentBuilderFactory.newInstance();
        parser.setNamespaceAware(true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        return parser;
    }
}
