import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import javax.xml.XMLConstants;
import javax.xml.crypto.OctetStreamData;
import javax.xml.crypto.URIDereferencer;
import javax.xml.crypto.URIReferenceException;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dom.DOMCryptoContext;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.ExcC14NParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI;
import org.w3c.dom.Element;

class DetachedSignatureOracle {
    private static final String XML_URI = "attachments/payload.xml";
    private static final String BINARY_URI = "https://example.invalid/attachments/payload.bin";
    private static final String XML_FILE = "detached-payload.xml";
    private static final String BINARY_FILE = "detached-payload.bin";
    private static final String BASE64_FILE = "detached-stream.b64";
    private static final byte[] DECODED = { 0, (byte) 0xff, 13, 10, 4, (byte) 0x80, 42 };

    public static void main(String[] args) throws Exception {
        var factory = XMLSignatureFactory.getInstance("DOM", new XMLDSigRI());
        if (args.length == 3 && args[0].equals("--generate-enveloped-stream")) {
            generateEnvelopedStream(factory, Path.of(args[1]), Path.of(args[2]));
            return;
        }
        if (args.length == 4 && args[0].equals("--verify-enveloped-stream")) {
            verifyEnvelopedStream(factory, Path.of(args[1]), loadPublicKey(Path.of(args[2])), Path.of(args[3]));
            return;
        }
        if (args.length >= 3 && args[0].equals("--generate-same-stream")) {
            generateSameStream(factory, Path.of(args[1]), Path.of(args[2]), streamIds(args, 3));
            return;
        }
        if (args.length >= 4 && args[0].equals("--verify-same-stream")) {
            verifySameStream(factory, Path.of(args[1]), loadPublicKey(Path.of(args[2])), Path.of(args[3]), streamIds(args, 4));
            return;
        }
        if (args.length == 2 && args[0].equals("--generate-mixed")) {
            generateMixed(factory, Path.of(args[1]));
            System.out.println(factory.getProvider() + " verified the mixed signature and exact reference bytes");
            return;
        }
        if (args.length == 4 && args[0].equals("--verify-mixed")) {
            verifyMixed(factory, Path.of(args[1]), loadPublicKey(Path.of(args[2])), Path.of(args[3]));
            System.out.println(factory.getProvider() + " verified the mixed signature and exact reference bytes");
            return;
        }
        if (args.length == 2 && args[0].equals("--generate-base64")) {
            var output = Path.of(args[1]);
            String encoded = Base64.getMimeEncoder(4, new byte[] { '\r', '\n' }).encodeToString(DECODED);
            Files.writeString(output.resolve(BASE64_FILE), "\t" + encoded + "\n", StandardCharsets.US_ASCII);
            writeDetached(factory, output, true);
            System.out.println(factory.getProvider() + " signed and verified exact raw and Base64-decoded digest inputs");
            return;
        }
        if (args.length == 4 && args[0].equals("--verify-base64")) {
            var content = readBase64Content(Path.of(args[3]));
            verify(factory, Path.of(args[1]), loadPublicKey(Path.of(args[2])), content, decodedContent(content));
            System.out.println(factory.getProvider() + " verified exact raw and Base64-decoded digest inputs");
            return;
        }
        if (args.length == 2 && args[0].equals("--generate")) {
            generate(factory, Path.of(args[1]));
        } else if (args.length == 4 && args[0].equals("--verify")) {
            Path signature = Path.of(args[1]);
            var key = loadPublicKey(Path.of(args[2]));
            var content = readContent(Path.of(args[3]));
            verify(factory, signature, key, content);
        } else {
            throw new IllegalArgumentException("Expected --generate[-mixed|-base64] directory or --verify[-mixed|-base64] signature publicKey contentDirectory");
        }
        System.out.println(factory.getProvider() + " verified both detached references");
    }

    private static void generateEnvelopedStream(XMLSignatureFactory factory, Path unsigned, Path output) throws Exception {
        var document = parser().newDocumentBuilder().parse(unsigned.toFile());
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var key = generator.generateKeyPair();
        var reference = factory.newReference("", factory.newDigestMethod(DigestMethod.SHA256, null),
            List.of(factory.newTransform(javax.xml.crypto.dsig.Transform.ENVELOPED, (TransformParameterSpec) null),
                factory.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)), null, null);
        var signedInfo = factory.newSignedInfo(factory.newCanonicalizationMethod(
            CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
            factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), List.of(reference));
        var signing = new DOMSignContext(key.getPrivate(), document.getDocumentElement());
        signing.setDefaultNamespacePrefix("ds");
        setWholeDocumentDereferencer(factory, signing);
        factory.newXMLSignature(signedInfo, null).sign(signing);
        var xml = output.resolve("enveloped-stream-santuario.xml");
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(document), new StreamResult(xml.toFile()));
        verifyEnvelopedStream(factory, xml, key.getPublic(), output.resolve("enveloped-stream-expected.c14n"));
        writePublicKey(output.resolve("enveloped-stream-santuario-key.pem"), key.getPublic());
    }

    private static void verifyEnvelopedStream(XMLSignatureFactory factory, Path path, PublicKey key, Path canonical)
            throws Exception {
        var document = parser().newDocumentBuilder().parse(path.toFile());
        var signatures = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (signatures.getLength() != 1 || signatures.item(0).getParentNode() != document.getDocumentElement())
            throw new IllegalStateException("Expected one direct Signature");
        var validation = new DOMValidateContext(key, signatures.item(0));
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        setWholeDocumentDereferencer(factory, validation);
        var parsed = factory.unmarshalXMLSignature(validation);
        var references = parsed.getSignedInfo().getReferences();
        if (references.size() != 1 || !"".equals(references.getFirst().getURI()) || !parsed.validate(validation))
            throw new IllegalStateException("Whole-document signature or digest failed");
        try (var digestInput = references.getFirst().getDigestInputStream()) {
            Files.copy(digestInput, canonical, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        System.out.println(factory.getProvider() + " verified the enveloped signature and captured its canonical digest input");
    }

    private static void setWholeDocumentDereferencer(XMLSignatureFactory factory, DOMCryptoContext context) {
        context.setURIDereferencer((reference, cryptoContext) -> {
            if (!"".equals(reference.getURI()))
                throw new URIReferenceException("Expected an explicit empty URI");
            return factory.getURIDereferencer().dereference(reference, cryptoContext);
        });
    }

    private static List<String> streamIds(String[] args, int start) {
        return args.length == start ? List.of("payload") : List.of(java.util.Arrays.copyOfRange(args, start, args.length));
    }

    private static void generateSameStream(XMLSignatureFactory factory, Path unsigned, Path output, List<String> ids) throws Exception {
        var document = parser().newDocumentBuilder().parse(unsigned.toFile());
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var key = generator.generateKeyPair();
        var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var transform = factory.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null);
        var references = new java.util.ArrayList<javax.xml.crypto.dsig.Reference>();
        for (String id : ids)
            references.add(factory.newReference("#" + id, digest, List.of(transform), null, null));
        var signedInfo = factory.newSignedInfo(factory.newCanonicalizationMethod(
            CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
            factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), references);
        var signing = new DOMSignContext(key.getPrivate(), document.getDocumentElement());
        signing.setDefaultNamespacePrefix("ds");
        registerStreamIds(factory, signing, document, ids);
        factory.newXMLSignature(signedInfo, null).sign(signing);
        String stem = ids.size() == 1 ? "same-stream" : "same-stream-multiple";
        var xml = output.resolve(stem + "-santuario.xml");
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(document), new StreamResult(xml.toFile()));
        verifySameStream(factory, xml, key.getPublic(),
            output.resolve(stem + (ids.size() == 1 ? "-expected.c14n" : "-expected")), ids);
        writePublicKey(output.resolve(stem + "-santuario-key.pem"), key.getPublic());
    }

    private static void verifySameStream(XMLSignatureFactory factory, Path path, PublicKey key, Path canonical,
                                         List<String> ids) throws Exception {
        var document = parser().newDocumentBuilder().parse(path.toFile());
        var signatures = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (signatures.getLength() != 1 || signatures.item(0).getParentNode() != document.getDocumentElement())
            throw new IllegalStateException("Expected one direct Signature");
        var validation = new DOMValidateContext(key, signatures.item(0));
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        registerStreamIds(factory, validation, document, ids);
        var parsed = factory.unmarshalXMLSignature(validation);
        var references = parsed.getSignedInfo().getReferences();
        if (!references.stream().map(reference -> reference.getURI()).toList().equals(ids.stream().map(id -> "#" + id).toList())
                || !parsed.validate(validation))
            throw new IllegalStateException("Same-document signature or digest failed");
        for (int i = 0; i < references.size(); i++) {
            var destination = references.size() == 1 ? canonical : Path.of(canonical + "-" + ids.get(i) + ".c14n");
            try (var digestInput = references.get(i).getDigestInputStream()) {
                Files.copy(digestInput, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        }
        System.out.println(factory.getProvider() + " verified the same-document signature and captured its canonical digest input");
    }

    private static void registerStreamIds(XMLSignatureFactory factory, DOMCryptoContext context,
                                          org.w3c.dom.Document document, List<String> ids) {
        var found = new java.util.HashSet<String>();
        for (var node = document.getDocumentElement().getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element element && ids.contains(element.getAttribute("Id"))) {
                if (!found.add(element.getAttribute("Id")))
                    throw new IllegalStateException("Duplicate payload ID");
                context.setIdAttributeNS(element, null, "Id");
            }
        }
        if (!found.equals(java.util.Set.copyOf(ids)))
            throw new IllegalStateException("Missing direct payload");
        context.setURIDereferencer((reference, cryptoContext) -> {
            String uri = reference.getURI();
            if (uri == null || !uri.startsWith("#") || !found.contains(uri.substring(1)))
                throw new URIReferenceException("Unexpected reference URI");
            return factory.getURIDereferencer().dereference(reference, cryptoContext);
        });
    }

    private static void generate(XMLSignatureFactory factory, Path output) throws Exception {
        Files.writeString(output.resolve(XML_FILE),
            "<?xml version=\"1.0\"?>\r\n<Payload attribute='example' />\r\n", StandardCharsets.UTF_8);
        Files.write(output.resolve(BINARY_FILE), new byte[] { 0, (byte) 0xff, 13, 10, 4, (byte) 0x80 });
        writeDetached(factory, output, false);
    }

    private static void writeDetached(XMLSignatureFactory factory, Path output, boolean base64) throws Exception {
        var content = base64 ? readBase64Content(output) : readContent(output);
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var key = keyGenerator.generateKeyPair();
        var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var binary = base64 ? factory.newReference(BINARY_URI, digest, List.of(factory.newTransform(
            javax.xml.crypto.dsig.Transform.BASE64, (TransformParameterSpec) null)), null, null)
            : factory.newReference(BINARY_URI, digest);
        var references = List.of(factory.newReference(XML_URI, digest), binary);
        var canonicalization = factory.newCanonicalizationMethod(
            CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null);
        var signatureMethod = factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null);
        var signedInfo = factory.newSignedInfo(canonicalization, signatureMethod, references);
        var document = parser().newDocumentBuilder().newDocument();
        var signing = new DOMSignContext(key.getPrivate(), document);
        signing.setDefaultNamespacePrefix("ds");
        signing.setURIDereferencer(suppliedContent(content));
        factory.newXMLSignature(signedInfo, null).sign(signing);

        String stem = base64 ? "detached-stream-santuario" : "detached-santuario";
        var xml = output.resolve(stem + ".xml");
        TransformerFactory.newInstance().newTransformer().transform(
            new DOMSource(document), new StreamResult(xml.toFile()));
        verify(factory, xml, key.getPublic(), content, base64 ? decodedContent(content) : content);
        writePublicKey(output.resolve(stem + "-key.pem"), key.getPublic());
    }

    private static void writePublicKey(Path path, PublicKey key) throws Exception {
        Files.writeString(path, "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(key.getEncoded())
            + "\n-----END PUBLIC KEY-----\n");
    }

    private static void verify(XMLSignatureFactory factory, Path xml, PublicKey key, Map<String, byte[]> content)
            throws Exception {
        verify(factory, xml, key, content, content);
    }

    private static void verify(XMLSignatureFactory factory, Path xml, PublicKey key, Map<String, byte[]> content,
                               Map<String, byte[]> expected)
            throws Exception {
        var signature = parser().newDocumentBuilder().parse(xml.toFile()).getDocumentElement();
        var validation = new DOMValidateContext(key, signature);
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        validation.setURIDereferencer(suppliedContent(content));
        var parsed = factory.unmarshalXMLSignature(validation);
        if (!parsed.validate(validation))
            throw new IllegalStateException("SignatureValue or a reference digest failed");
        var references = parsed.getSignedInfo().getReferences();
        var seen = new java.util.HashSet<String>();
        for (var reference : references) {
            try (var digestInput = reference.getDigestInputStream()) {
                if (!seen.add(reference.getURI()) ||
                        !java.util.Arrays.equals(expected.get(reference.getURI()), digestInput.readAllBytes()))
                    throw new IllegalStateException("Unexpected digest input for " + reference.getURI());
            }
        }
        if (!seen.equals(content.keySet()))
            throw new IllegalStateException("The signature did not cover both supplied inputs");
    }

    private static void generateMixed(XMLSignatureFactory factory, Path output) throws Exception {
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var key = keyGenerator.generateKeyPair();
        generateMixedSignature(factory, output, key, false, "mixed-santuario.xml");
        generateMixedSignature(factory, output, key, true, "mixed-santuario-inclusive.xml");
        writePublicKey(output.resolve("mixed-santuario-key.pem"), key.getPublic());
    }

    private static void generateMixedSignature(XMLSignatureFactory factory, Path output, KeyPair key,
                                               boolean inclusiveSignedInfo, String name) throws Exception {
        var document = parser().newDocumentBuilder().parse(output.resolve("mixed-unsigned.xml").toFile());
        var attached = readContent(output);
        var digest = factory.newDigestMethod(DigestMethod.SHA256, null);
        var prefixes = new ExcC14NParameterSpec(List.of("#default", "p"));
        var references = List.of(
            factory.newReference("#canonical", digest, List.of(factory.newTransform(
                CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS, (TransformParameterSpec) null)), null, null),
            factory.newReference("#exclusive", digest, List.of(factory.newTransform(
                CanonicalizationMethod.EXCLUSIVE, prefixes)), null, null),
            factory.newReference(BINARY_URI, digest));
        var canonicalization = inclusiveSignedInfo
            ? factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS, (C14NMethodParameterSpec) null)
            : factory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, prefixes);
        var signedInfo = factory.newSignedInfo(canonicalization,
            factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), references);
        var signing = new DOMSignContext(key.getPrivate(), document.getDocumentElement());
        signing.setDefaultNamespacePrefix("ds");
        setMixedDereferencer(factory, signing, attached);
        registerMixedIds(signing, document.getDocumentElement());
        factory.newXMLSignature(signedInfo, null).sign(signing);

        var xml = output.resolve(name);
        TransformerFactory.newInstance().newTransformer().transform(
            new DOMSource(document), new StreamResult(xml.toFile()));
        verifyMixed(factory, xml, key.getPublic(), output);
    }
    private static void verifyMixed(XMLSignatureFactory factory, Path xml, PublicKey key, Path fixtures) throws Exception {
        var document = parser().newDocumentBuilder().parse(xml.toFile());
        var signatures = document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (signatures.getLength() != 1)
            throw new IllegalStateException("Expected one Signature");
        var validation = new DOMValidateContext(key, signatures.item(0));
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        var attached = readContent(fixtures);
        setMixedDereferencer(factory, validation, attached);
        registerMixedIds(validation, document.getDocumentElement());
        var parsed = factory.unmarshalXMLSignature(validation);
        if (!parsed.validate(validation)) {
            boolean signatureValid = parsed.getSignatureValue().validate(validation);
            for (var reference : parsed.getSignedInfo().getReferences())
                System.err.println(reference.getURI() + " valid=" + reference.validate(validation));
            throw new IllegalStateException("Mixed verification failed, SignatureValue valid=" + signatureValid);
        }

        String namespaces = " xmlns=\"urn:default\" xmlns:e=\"urn:xmlsecurity:envelope\" xmlns:p=\"urn:inclusive\"";
        String inherited = " xml:base=\"outer/\" xml:id=\"container\" xml:lang=\"en\"";
        String changedNamespaces = "<e:Shadow xmlns:p=\"urn:shadow\">three</e:Shadow>"
            + "<e:Cleared xmlns=\"\">four</e:Cleared>";
        String envelope = "<e:Envelope" + namespaces + " Id=\"envelope\"" + inherited
            + "><e:Item Id=\"canonical\">one&#xD;two</e:Item><e:Item Id=\"exclusive\">" + changedNamespaces + "</e:Item></e:Envelope>";
        var seen = new java.util.HashSet<String>();
        for (var reference : parsed.getSignedInfo().getReferences()) {
            String uri = reference.getURI();
            byte[] expected = switch (uri) {
                case "#canonical" -> ("<e:Item" + namespaces + " Id=\"canonical\"" + inherited
                    + ">one&#xD;two</e:Item>").getBytes(StandardCharsets.UTF_8);
                case "#exclusive" -> ("<e:Item" + namespaces + " Id=\"exclusive\">" + changedNamespaces + "</e:Item>")
                    .getBytes(StandardCharsets.UTF_8);
                case "#envelope" -> envelope.getBytes(StandardCharsets.UTF_8);
                case "" -> ("<?mixed format=\"xml\"?>\n" + envelope).getBytes(StandardCharsets.UTF_8);
                case BINARY_URI -> attached.get(uri);
                default -> throw new IllegalStateException("Unexpected reference URI " + uri);
            };
            try (var digestInput = reference.getDigestInputStream()) {
                byte[] actual = digestInput.readAllBytes();
                if (!seen.add(uri) || !java.util.Arrays.equals(expected, actual))
                    throw new IllegalStateException("Unexpected digest input for " + uri + ": "
                        + new String(actual, StandardCharsets.UTF_8));
            }
        }
        if (!seen.equals(java.util.Set.of("#canonical", "#exclusive", BINARY_URI)) &&
                !seen.equals(java.util.Set.of("#canonical", "#envelope", "", BINARY_URI)))
            throw new IllegalStateException("Expected the local payload, another local reference and the attachment");
    }

    private static void registerMixedIds(DOMCryptoContext context, Element root) {
        context.setIdAttributeNS(root, null, "Id");
        var items = root.getElementsByTagNameNS(root.getNamespaceURI(), "Item");
        for (int i = 0; i < items.getLength(); i++)
            context.setIdAttributeNS((Element) items.item(i), null, "Id");
    }

    private static void setMixedDereferencer(XMLSignatureFactory factory, DOMCryptoContext context,
                                             Map<String, byte[]> content) {
        context.setURIDereferencer((reference, cryptoContext) -> {
            String uri = reference.getURI();
            if (uri != null && List.of("", "#canonical", "#exclusive", "#envelope").contains(uri))
                return factory.getURIDereferencer().dereference(reference, cryptoContext);
            return suppliedContent(content).dereference(reference, cryptoContext);
        });
    }
    private static URIDereferencer suppliedContent(Map<String, byte[]> content) {
        return (reference, context) -> {
            byte[] data = content.get(reference.getURI());
            if (data == null)
                throw new URIReferenceException("The caller did not supply the exact URI");
            return new OctetStreamData(new ByteArrayInputStream(data), reference.getURI(), null);
        };
    }

    private static Map<String, byte[]> readContent(Path directory) throws Exception {
        return Map.of(XML_URI, Files.readAllBytes(directory.resolve(XML_FILE)),
            BINARY_URI, Files.readAllBytes(directory.resolve(BINARY_FILE)));
    }

    private static Map<String, byte[]> readBase64Content(Path directory) throws Exception {
        return Map.of(XML_URI, Files.readAllBytes(directory.resolve(XML_FILE)),
            BINARY_URI, Files.readAllBytes(directory.resolve(BASE64_FILE)));
    }

    private static Map<String, byte[]> decodedContent(Map<String, byte[]> content) {
        return Map.of(XML_URI, content.get(XML_URI), BINARY_URI, DECODED);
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
