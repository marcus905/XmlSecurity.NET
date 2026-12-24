import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import javax.xml.XMLConstants;
import javax.xml.crypto.OctetStreamData;
import javax.xml.crypto.URIReferenceException;
import javax.xml.crypto.dom.DOMCryptoContext;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.ExcC14NParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.crypto.dsig.spec.XPathFilterParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI;
import org.w3c.dom.Element;

class OctetTransitionOracle {
    private static final String NS = "urn:xmlsecurity:transition";
    private static final String ATTACHMENT = "attachments/transition.xml";
    private static final String CONTENT_FILE = "transitions-content.xml";

    public static void main(String[] args) throws Exception {
        var factory = XMLSignatureFactory.getInstance("DOM", new XMLDSigRI());
        if (args.length == 2 && args[0].equals("--generate")) {
            generate(factory, Path.of(args[1]));
        } else if (args.length == 4 && args[0].equals("--verify")) {
            verify(factory, Path.of(args[1]), loadPublicKey(Path.of(args[2])), Path.of(args[3]));
        } else {
            throw new IllegalArgumentException("Expected --generate directory or --verify signature publicKey contentDirectory");
        }
        System.out.println(factory.getProvider() + " verified all three Exclusive C14N reference inputs byte-for-byte");
    }

    private static void generate(XMLSignatureFactory factory, Path fixtures) throws Exception {
        byte[] content = Files.readAllBytes(fixtures.resolve(CONTENT_FILE));
        String unsigned = "<Envelope><Encoded Id=\"encoded\">" + Base64.getEncoder().encodeToString(content)
            + "</Encoded><Native Id=\"native\">" + new String(content, StandardCharsets.UTF_8).stripTrailing()
            + "</Native></Envelope>";
        Path input = fixtures.resolve("transitions-unsigned.xml");
        Files.writeString(input, unsigned, StandardCharsets.UTF_8);
        var document = parser().newDocumentBuilder().parse(input.toFile());
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var key = keyGenerator.generateKeyPair();
        var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var xpath = new XPathFilterParameterSpec("ancestor-or-self::p:Keep", Map.of("p", NS));
        var prefixes = new ExcC14NParameterSpec(List.of("#default", "q"));
        var references = List.of(
            factory.newReference("#encoded", digest, List.of(
                factory.newTransform(Transform.BASE64, (TransformParameterSpec) null),
                factory.newTransform(Transform.XPATH, xpath),
                factory.newTransform(CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS, prefixes)), null, null),
            factory.newReference(ATTACHMENT, digest, List.of(
                factory.newTransform(Transform.XPATH, xpath),
                factory.newTransform(CanonicalizationMethod.EXCLUSIVE, prefixes)), null, null),
            factory.newReference("#native", digest, List.of(
                factory.newTransform(Transform.XPATH, xpath),
                factory.newTransform(CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS, prefixes)), null, null));
        var canonicalization = factory.newCanonicalizationMethod(
            CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null);
        var signedInfo = factory.newSignedInfo(canonicalization,
            factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), references);
        var signing = new DOMSignContext(key.getPrivate(), document.getDocumentElement());
        signing.setDefaultNamespacePrefix("ds");
        setContext(factory, signing, document.getDocumentElement(), content);
        factory.newXMLSignature(signedInfo, null).sign(signing);

        var xml = fixtures.resolve("transitions-santuario.xml");
        TransformerFactory.newInstance().newTransformer().transform(
            new DOMSource(document), new StreamResult(xml.toFile()));
        verify(factory, xml, key.getPublic(), fixtures);
        Files.writeString(fixtures.resolve("transitions-santuario-key.pem"), "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(key.getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----\n");
    }

    private static void verify(XMLSignatureFactory factory, Path xml, PublicKey key, Path fixtures) throws Exception {
        var document = parser().newDocumentBuilder().parse(xml.toFile());
        var signatures = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (signatures.getLength() != 1)
            throw new IllegalStateException("Expected one Signature");
        var validation = new DOMValidateContext(key, signatures.item(0));
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        setContext(factory, validation, document.getDocumentElement(), Files.readAllBytes(fixtures.resolve(CONTENT_FILE)));
        var parsed = factory.unmarshalXMLSignature(validation);
        if (!parsed.validate(validation))
            throw new IllegalStateException("SignatureValue or a reference digest failed");

        String left = "<d:Keep xmlns=\"urn:default\" xmlns:d=\"" + NS + "\" xmlns:q=\"urn:q\" n=\"1\">left";
        String right = "<d:Cleared xmlns=\"\">gap</d:Cleared></d:Keep>"
            + "<d:Keep xmlns=\"urn:default\" xmlns:d=\"" + NS + "\" xmlns:q=\"urn:q:changed\" n=\"2\" q:attribute=\"yes\">right</d:Keep>";
        var references = parsed.getSignedInfo().getReferences();
        var uris = List.of("#encoded", ATTACHMENT, "#native");
        if (references.size() != uris.size())
            throw new IllegalStateException("Expected three references");
        for (int i = 0; i < references.size(); i++) {
            var reference = references.get(i);
            String expected = left + (i == 0 ? "<!--retain-->" : "") + right;
            try (var digestInput = reference.getDigestInputStream()) {
                byte[] actual = digestInput.readAllBytes();
                if (!uris.get(i).equals(reference.getURI()) || !Arrays.equals(expected.getBytes(StandardCharsets.UTF_8), actual))
                    throw new IllegalStateException("Unexpected digest bytes in " + reference.getURI() + ": "
                        + new String(actual, StandardCharsets.UTF_8));
            }
        }
    }

    private static void setContext(XMLSignatureFactory factory, DOMCryptoContext context, Element root, byte[] attachment) {
        context.setIdAttributeNS((Element) root.getElementsByTagName("Encoded").item(0), null, "Id");
        context.setIdAttributeNS((Element) root.getElementsByTagName("Native").item(0), null, "Id");
        context.setURIDereferencer((reference, cryptoContext) -> {
            String uri = reference.getURI();
            if (ATTACHMENT.equals(uri))
                return new OctetStreamData(new ByteArrayInputStream(attachment), uri, null);
            if ("#encoded".equals(uri) || "#native".equals(uri))
                return factory.getURIDereferencer().dereference(reference, cryptoContext);
            throw new URIReferenceException("Unexpected reference URI");
        });
    }

    private static PublicKey loadPublicKey(Path path) throws Exception {
        String pem = Files.readString(path).replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "");
        return KeyFactory.getInstance("RSA").generatePublic(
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
