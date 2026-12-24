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
import java.util.HashSet;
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
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.crypto.dsig.spec.XPathFilterParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI;
import org.w3c.dom.Element;

class TransformSignatureOracle {
    private static final String NS = "urn:xmlsecurity:transforms";
    private static final String ATTACHMENT = "attachments/payload.b64";
    private static final String ATTACHMENT_FILE = "transforms-detached.b64";
    private static final String CHAIN_ATTACHMENT = "attachments/double.b64";
    private static final String CHAIN_ATTACHMENT_FILE = "chains-detached.b64";

    public static void main(String[] args) throws Exception {
        var factory = XMLSignatureFactory.getInstance("DOM", new XMLDSigRI());
        if (args.length == 2 && args[0].equals("--generate-chains")) {
            generateChains(factory, Path.of(args[1]));
        } else if (args.length == 4 && args[0].equals("--verify-chains")) {
            verify(factory, Path.of(args[1]), loadPublicKey(Path.of(args[2])), Path.of(args[3]), true);
        } else if (args.length == 2 && args[0].equals("--generate")) {
            generate(factory, Path.of(args[1]));
        } else if (args.length == 4 && args[0].equals("--verify")) {
            verify(factory, Path.of(args[1]), loadPublicKey(Path.of(args[2])), Path.of(args[3]), false);
        } else {
            throw new IllegalArgumentException("Expected --generate[-chains] directory or --verify[-chains] signature publicKey contentDirectory");
        }
        System.out.println(factory.getProvider() + " verified all four transform references and exact digest bytes");
    }

    private static void generate(XMLSignatureFactory factory, Path fixtures) throws Exception {
        Files.writeString(fixtures.resolve(ATTACHMENT_FILE), "AQ!ID\r\nBA==\r\n", StandardCharsets.US_ASCII);
        var document = parser().newDocumentBuilder().parse(fixtures.resolve("transforms-unsigned.xml").toFile());
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var key = keyGenerator.generateKeyPair();
        var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var namespaces = Map.of("p", NS);
        var selectIslands = new XPathFilterParameterSpec(
            "ancestor-or-self::p:Keep", namespaces);
        var selectChunks = new XPathFilterParameterSpec("self::text()[parent::p:Chunk]", namespaces);
        var references = List.of(
            factory.newReference("#islands", digest, List.of(
                factory.newTransform(Transform.XPATH, selectIslands),
                factory.newTransform(CanonicalizationMethod.INCLUSIVE_11, (TransformParameterSpec) null)), null, null),
            factory.newReference("#chunks", digest, List.of(
                factory.newTransform(Transform.XPATH, selectChunks),
                factory.newTransform(Transform.BASE64, (TransformParameterSpec) null)), null, null),
            factory.newReference("#whole", digest,
                List.of(factory.newTransform(Transform.BASE64, (TransformParameterSpec) null)), null, null),
            factory.newReference(ATTACHMENT, digest,
                List.of(factory.newTransform(Transform.BASE64, (TransformParameterSpec) null)), null, null));
        var canonicalization = factory.newCanonicalizationMethod(
            CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null);
        var signedInfo = factory.newSignedInfo(canonicalization,
            factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), references);
        var signing = new DOMSignContext(key.getPrivate(), document.getDocumentElement());
        signing.setDefaultNamespacePrefix("ds");
        setContext(factory, signing, document.getDocumentElement(), fixtures, false);
        factory.newXMLSignature(signedInfo, null).sign(signing);

        var xml = fixtures.resolve("transforms-santuario.xml");
        TransformerFactory.newInstance().newTransformer().transform(
            new DOMSource(document), new StreamResult(xml.toFile()));
        verify(factory, xml, key.getPublic(), fixtures, false);
        writePublicKey(fixtures.resolve("transforms-santuario-key.pem"), key.getPublic());
    }

    private static void writePublicKey(Path output, PublicKey key) throws Exception {
        Files.writeString(output, "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(key.getEncoded())
            + "\n-----END PUBLIC KEY-----\n");
    }

    private static void generateChains(XMLSignatureFactory factory, Path fixtures) throws Exception {
        Files.writeString(fixtures.resolve(CHAIN_ATTACHMENT_FILE), "QVFJREJBPT0=\r\n", StandardCharsets.US_ASCII);
        var document = parser().newDocumentBuilder().parse(fixtures.resolve("chains-unsigned.xml").toFile());
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var key = keyGenerator.generateKeyPair();
        var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var namespaces = Map.of("p", NS, "ds", XMLSignature.XMLNS);
        var selectIslands = new XPathFilterParameterSpec(
            "ancestor-or-self::p:Keep or ancestor-or-self::ds:Signature", namespaces);
        var selectChunks = new XPathFilterParameterSpec("self::text()[parent::p:Chunk]", namespaces);
        var base64 = factory.newTransform(Transform.BASE64, (TransformParameterSpec) null);
        var references = List.of(
            factory.newReference("", digest, List.of(
                factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null),
                factory.newTransform(Transform.XPATH, selectIslands)), null, null),
            factory.newReference("#unfiltered", digest),
            factory.newReference("#doubleencoded", digest, List.of(
                factory.newTransform(Transform.XPATH, selectChunks), base64,
                factory.newTransform(Transform.BASE64, (TransformParameterSpec) null)), null, null),
            factory.newReference(CHAIN_ATTACHMENT, digest, List.of(
                factory.newTransform(Transform.BASE64, (TransformParameterSpec) null),
                factory.newTransform(Transform.BASE64, (TransformParameterSpec) null)), null, null));
        var canonicalization = factory.newCanonicalizationMethod(
            CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null);
        var signedInfo = factory.newSignedInfo(canonicalization,
            factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), references);
        var signing = new DOMSignContext(key.getPrivate(), document.getDocumentElement());
        signing.setDefaultNamespacePrefix("ds");
        setContext(factory, signing, document.getDocumentElement(), fixtures, true);
        factory.newXMLSignature(signedInfo, null).sign(signing);

        var xml = fixtures.resolve("chains-santuario.xml");
        TransformerFactory.newInstance().newTransformer().transform(
            new DOMSource(document), new StreamResult(xml.toFile()));
        verify(factory, xml, key.getPublic(), fixtures, true);
        writePublicKey(fixtures.resolve("chains-santuario-key.pem"), key.getPublic());
    }

    private static void verify(XMLSignatureFactory factory, Path xml, PublicKey key, Path fixtures, boolean chains)
            throws Exception {
        var document = parser().newDocumentBuilder().parse(xml.toFile());
        var signatures = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (signatures.getLength() != 1)
            throw new IllegalStateException("Expected one Signature");
        var validation = new DOMValidateContext(key, signatures.item(0));
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        setContext(factory, validation, document.getDocumentElement(), fixtures, chains);
        var parsed = factory.unmarshalXMLSignature(validation);
        if (!parsed.validate(validation)) {
            boolean signatureValid = parsed.getSignatureValue().validate(validation);
            for (var reference : parsed.getSignedInfo().getReferences())
                System.err.println(reference.getURI() + " valid=" + reference.validate(validation));
            throw new IllegalStateException("Transform verification failed, SignatureValue valid=" + signatureValid);
        }

        String islands = "<d:Keep xmlns:d=\"" + NS + "\" seq=\"1\">left&amp;</d:Keep>"
            + "<d:Keep xmlns:d=\"" + NS + "\" seq=\"2\" xml:lang=\"fr\">right</d:Keep>";
        var expected = Map.of(
            "#islands", islands.getBytes(StandardCharsets.UTF_8),
            "#chunks", new byte[] { 0, 1, 2, (byte) 0xff },
            "#whole", new byte[] { 0, 1, 2, (byte) 0xff },
            ATTACHMENT, new byte[] { 1, 2, 3, 4 });
        if (chains) {
            String canonical10 = "<d:Keep xmlns:d=\"" + NS + "\" n=\"1\" xml:base=\"top/\" xml:id=\"scope\">left</d:Keep>"
                + "<d:Keep xmlns:d=\"" + NS + "\" n=\"2\" xml:base=\"branch/\" xml:id=\"scope\" xml:lang=\"fr\">right</d:Keep>";
            String whole = "<d:Plain xmlns:d=\"" + NS + "\" Id=\"unfiltered\" xml:base=\"top/\" xml:id=\"scope\">onetwo</d:Plain>";
            expected = Map.of(
                "", canonical10.getBytes(StandardCharsets.UTF_8),
                "#unfiltered", whole.getBytes(StandardCharsets.UTF_8),
                "#doubleencoded", new byte[] { 0, 1, 2, (byte) 0xff },
                CHAIN_ATTACHMENT, new byte[] { 1, 2, 3, 4 });
        }
        var seen = new HashSet<String>();
        for (var reference : parsed.getSignedInfo().getReferences()) {
            String uri = reference.getURI();
            if (chains && (uri.isEmpty() || "#unfiltered".equals(uri))) {
                int expectedCount = uri.isEmpty() ? 2 : 0;
                if (reference.getTransforms().size() != expectedCount)
                    throw new IllegalStateException("Expected implicit C14N 1.0 for " + uri);
            }
            try (var digestInput = reference.getDigestInputStream()) {
                byte[] actual = digestInput.readAllBytes();
                if (!seen.add(uri) || !Arrays.equals(expected.get(uri), actual))
                    throw new IllegalStateException("Unexpected digest input for " + uri + ": "
                        + java.util.HexFormat.of().formatHex(actual));
            }
        }
        if (!seen.equals(expected.keySet()))
            throw new IllegalStateException("Expected all four references");
    }

    private static void setContext(XMLSignatureFactory factory, DOMCryptoContext context, Element root, Path fixtures, boolean chains)
            throws Exception {
        var elements = root.getElementsByTagNameNS(NS, "*");
        for (int i = 0; i < elements.getLength(); i++) {
            var element = (Element) elements.item(i);
            if (element.hasAttribute("Id"))
                context.setIdAttributeNS(element, null, "Id");
        }
        byte[] attachment = Files.readAllBytes(fixtures.resolve(chains ? CHAIN_ATTACHMENT_FILE : ATTACHMENT_FILE));
        context.setURIDereferencer((reference, cryptoContext) -> {
            String uri = reference.getURI();
            if ((chains ? CHAIN_ATTACHMENT : ATTACHMENT).equals(uri))
                return new OctetStreamData(new ByteArrayInputStream(attachment), uri, null);
            if (uri != null && (chains ? List.of("", "#unfiltered", "#doubleencoded")
                : List.of("#islands", "#chunks", "#whole")).contains(uri))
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
