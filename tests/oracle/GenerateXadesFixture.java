import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.xml.XMLConstants;
import javax.xml.crypto.URIReferenceException;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI;
import org.w3c.dom.Element;
import eu.europa.esig.dss.enumerations.*;
import eu.europa.esig.dss.model.*;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import eu.europa.esig.dss.xades.reference.CanonicalizationTransform;
import eu.europa.esig.dss.xades.reference.DSSReference;
import eu.europa.esig.dss.xades.validation.XMLDocumentValidator;

class GenerateXadesFixture {
    private static final String C14N11 = "http://www.w3.org/2006/12/xml-c14n11";
    private static final String XADES = "http://uri.etsi.org/01903/v1.3.2#";
    private record ReferenceInput(String uri, byte[] bytes) {}

    public static void main(String[] args) throws Exception {
        if (args[0].equals("--compare-references")) {
            try (var source = Files.newInputStream(Path.of(args[3]))) {
                var factory = java.security.cert.CertificateFactory.getInstance("X.509");
                var certificate = (X509Certificate)factory.generateCertificate(source);
                var supplied = args.length == 5 ? attachments(Path.of(args[4]), false) : List.<DSSDocument>of();
                var before = verifyWithSantuario(Path.of(args[1]), certificate, supplied, true);
                var after = verifyWithSantuario(Path.of(args[2]), certificate, supplied, true);
                if (before.size() != supplied.size() + (supplied.isEmpty() ? 2 : 1) || before.size() != after.size())
                    throw new IllegalStateException("Unexpected signed reference count");
                for (int i = 0; i < before.size(); i++)
                    if (!before.get(i).uri().equals(after.get(i).uri()) ||
                            !java.util.Arrays.equals(before.get(i).bytes(), after.get(i).bytes()))
                        throw new IllegalStateException("Augmentation changed signed reference " + before.get(i).uri());
                System.out.println("Santuario compared all " + before.size() + " signed reference inputs byte for byte");
            }
            return;
        }
        if (args[0].equals("--verify")) {
            try (var file = Files.newInputStream(Path.of(args[2]))) {
                var factory = java.security.cert.CertificateFactory.getInstance("X.509");
                var certificate = (X509Certificate) factory.generateCertificate(file);
                verifyBaselineB(Path.of(args[1]), certificate,
                    args.length > 3 ? attachments(Path.of(args[3]), args.length == 5 && args[4].equals("--single")) : List.of());
            }
            return;
        }
        var output = Path.of(args[1]);
        String mode = args.length == 3 ? args[2] : "";
        boolean single = mode.equals("--detached-single");
        boolean alternateEnveloped = mode.equals("--enveloped-sha512");
        boolean enveloped = mode.equals("--enveloped") || alternateEnveloped;
        boolean detached = mode.equals("--detached") || single;
        var digest = single ? DigestAlgorithm.SHA384 : alternateEnveloped ? DigestAlgorithm.SHA512 : DigestAlgorithm.SHA256;
        var store = KeyStore.getInstance("PKCS12");
        // This keystore is used only for synthetic fixture generation.
        char[] password = "fixture-only".toCharArray();
        try (var file = Files.newInputStream(Path.of(args[0]))) {
            store.load(file, password);
        }
        var certificate = (X509Certificate) store.getCertificate("fixture");
        var token = new CertificateToken(certificate);
        var parameters = new XAdESSignatureParameters();
        parameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
        parameters.setSignaturePackaging(detached ? SignaturePackaging.DETACHED : enveloped ? SignaturePackaging.ENVELOPED : SignaturePackaging.ENVELOPING);
        parameters.setDigestAlgorithm(digest);
        parameters.setSigningCertificate(token);
        if (single) {
            parameters.setSigningCertificateDigestMethod(DigestAlgorithm.SHA384);
            parameters.setSignedInfoCanonicalizationMethod(javax.xml.crypto.dsig.CanonicalizationMethod.INCLUSIVE);
            parameters.setSignedPropertiesCanonicalizationMethod(javax.xml.crypto.dsig.CanonicalizationMethod.INCLUSIVE);
        }
        if (alternateEnveloped) {
            parameters.setSignedInfoCanonicalizationMethod(C14N11);
            parameters.setSignedPropertiesCanonicalizationMethod(C14N11);
        }
        if (!enveloped && !detached) parameters.setSigningCertificateDigestMethod(DigestAlgorithm.SHA256);
        parameters.setCertificateChain(List.of(token));
        parameters.bLevel().setTrustAnchorBPPolicy(false);
        if (!enveloped && !detached) parameters.setSignedInfoCanonicalizationMethod(C14N11);
        if (!enveloped && !detached) parameters.setSignedPropertiesCanonicalizationMethod(C14N11);
        if (!enveloped && !detached) parameters.setSignKeyInfo(false);
        if (!enveloped && !detached) parameters.setEmbedXML(true);
        var document = new InMemoryDocument(
            "<t:Payload xmlns:t=\"urn:xmlsecurity:test\">84</t:Payload>".getBytes(StandardCharsets.UTF_8),
            "payload.xml", MimeTypeEnum.XML);
        if (!enveloped && !detached) {
            var reference = new DSSReference();
            reference.setId("payload-reference");
            reference.setUri("#payload-object");
            reference.setType(XMLSignature.XMLNS + "Object");
            reference.setContents(document);
            reference.setDigestMethodAlgorithm(DigestAlgorithm.SHA256);
            reference.setTransforms(List.of(new CanonicalizationTransform(C14N11)));
            parameters.setReferences(List.of(reference));
        }
        var service = new XAdESService(new CommonCertificateVerifier(true));
        var algorithm = SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.RSA, digest);
        var signer = Signature.getInstance(algorithm.getJCEId());
        signer.initSign((PrivateKey) store.getKey("fixture", password));
        List<DSSDocument> supplied = detached ? attachments(output, single) : List.of();
        signer.update((detached ? service.getDataToSign(supplied, parameters)
            : service.getDataToSign(document, parameters)).getBytes());
        var value = new SignatureValue(algorithm, signer.sign());
        var signed = detached ? service.signDocument(supplied, parameters, value)
            : service.signDocument(document, parameters, value);

        String stem = single ? "xades-detached-single" : alternateEnveloped ? "xades-enveloped-sha512"
            : detached ? "xades-detached" : enveloped ? "xades-enveloped" : "xades-baseline-b";
        var xml = output.resolve(stem + ".xml");
        signed.save(xml.toString());
        verifyBaselineB(xml, certificate, supplied);
        Files.write(output.resolve(stem.equals("xades-baseline-b") ? "xades-certificate.cer" : stem + ".cer"), certificate.getEncoded());
    }

    private static List<DSSDocument> attachments(Path directory, boolean single) {
        var binary = new FileDocument(directory.resolve("detached-payload.bin").toFile());
        return single ? List.of(binary) : List.of(new FileDocument(directory.resolve("detached-payload.xml").toFile()), binary);
    }
    private static void verifyBaselineB(Path xml, X509Certificate certificate, List<DSSDocument> supplied) throws Exception {
        verifyWithSantuario(xml, certificate, supplied);
        var verifier = new XMLDocumentValidator(new FileDocument(xml.toFile()));
        verifier.setCertificateVerifier(new CommonCertificateVerifier(true));
        verifier.setDetachedContents(supplied);
        var signatures = verifier.validateDocument().getDiagnosticData().getSignatures();
        if (signatures.size() != 1 || signatures.getFirst().getSignatureFormat() != SignatureLevel.XAdES_BASELINE_B
                || !signatures.getFirst().isSignatureValid() || !signatures.getFirst().isBLevelTechnicallyValid()) {
            throw new IllegalStateException("DSS did not recognize an intact XAdES Baseline B signature");
        }
        System.out.println("DSS diagnosed intact XAdES Baseline B and Santuario verified XMLDSIG");
    }

    static void verifyWithSantuario(Path xml, X509Certificate certificate, List<DSSDocument> supplied) throws Exception {
        verifyWithSantuario(xml, certificate, supplied, false);
    }

    private static List<ReferenceInput> verifyWithSantuario(Path xml, X509Certificate certificate,
                                                           List<DSSDocument> supplied, boolean capture) throws Exception {
        var parser = DocumentBuilderFactory.newInstance();
        parser.setNamespaceAware(true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var document = parser.newDocumentBuilder().parse(xml.toFile());
        var signature = (Element) document.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature").item(0);
        var context = new DOMValidateContext(certificate.getPublicKey(), signature);
        context.setProperty("org.jcp.xml.dsig.secureValidation", true);
        if (capture)
            context.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        registerIds(context, signature, XMLSignature.XMLNS, "Object");
        registerIds(context, signature, XADES, "SignedProperties");
        var factory = XMLSignatureFactory.getInstance("DOM", new XMLDSigRI());
        var content = new java.util.HashMap<String, byte[]>();
        for (var item : supplied) {
            try (var stream = item.openStream()) {
                content.put(item.getName(), stream.readAllBytes());
            }
        }
        context.setURIDereferencer((uri, cryptoContext) -> {
            byte[] attachment = content.get(uri.getURI());
            if (attachment != null)
                return new javax.xml.crypto.OctetStreamData(new java.io.ByteArrayInputStream(attachment), uri.getURI(), null);
            if (uri.getURI() == null || !uri.getURI().isEmpty() && !uri.getURI().matches("#[A-Za-z_][A-Za-z0-9._-]*"))
                throw new URIReferenceException("Expected a shortname same-document reference");
            return factory.getURIDereferencer().dereference(uri, cryptoContext);
        });
        var parsed = factory.unmarshalXMLSignature(context);
        if (!parsed.validate(context))
            throw new IllegalStateException("Santuario rejected the signature or a reference digest");
        System.out.println(factory.getProvider());
        var inputs = new java.util.ArrayList<ReferenceInput>();
        if (capture)
            for (var reference : parsed.getSignedInfo().getReferences())
                try (var bytes = reference.getDigestInputStream()) {
                    if (bytes == null)
                        throw new IllegalStateException("Santuario did not expose a digest input");
                    inputs.add(new ReferenceInput(reference.getURI(), bytes.readAllBytes()));
                }
        return inputs;
    }

    private static void registerIds(DOMValidateContext context, Element signature, String namespace, String name) {
        var elements = signature.getElementsByTagNameNS(namespace, name);
        for (int i = 0; i < elements.getLength(); i++) {
            var element = (Element) elements.item(i);
            if (element.hasAttribute("Id"))
                context.setIdAttributeNS(element, null, "Id");
        }
    }
}
