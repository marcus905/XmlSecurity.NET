import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import javax.xml.XMLConstants;
import javax.xml.crypto.URIReferenceException;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.spec.XPathFilter2ParameterSpec;
import javax.xml.crypto.dsig.spec.XPathType;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Element;

class GenerateFixture {
    public static void main(String[] args) throws Exception {
        var output = Path.of(args[0]);
        boolean fragment = args.length >= 2 && args[1].equals("--fragment");
        String uri = fragment ? "#payload" : "";
        var factory = args.length == 3 && args[2].equals("--santuario")
            ? XMLSignatureFactory.getInstance("DOM",
                Class.forName("org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI")
                    .asSubclass(java.security.Provider.class).getConstructor().newInstance())
            : XMLSignatureFactory.getInstance("DOM");
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var key = keyGenerator.generateKeyPair();

        var parser = DocumentBuilderFactory.newInstance();
        parser.setNamespaceAware(true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var builder = parser.newDocumentBuilder();
        var document = builder.newDocument();
        var root = document.createElementNS("urn:xmlsecurity:test", "t:Envelope");
        root.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:t", "urn:xmlsecurity:test");
        root.setAttributeNS(XMLConstants.XML_NS_URI, "xml:id", "envelope");
        document.appendChild(root);
        var payload = document.createElementNS("urn:xmlsecurity:test", "t:Payload");
        payload.setTextContent("42");
        if (fragment) {
            payload.setAttribute("Id", "payload");
            payload.appendChild(document.createComment("shortname references exclude comments"));
        }
        root.appendChild(payload);
        root.appendChild(document.createComment("outside reference coverage"));

        var filter = new XPathType(
            fragment ? "/t:Envelope/t:Payload | /t:Envelope/Unsigned" : "/t:Envelope/t:Payload", XPathType.Filter.INTERSECT,
            Map.of("t", "urn:xmlsecurity:test"));
        var transforms = List.of(
            factory.newTransform(Transform.XPATH2, new XPathFilter2ParameterSpec(List.of(filter))),
            factory.newTransform(CanonicalizationMethod.INCLUSIVE_11, (javax.xml.crypto.dsig.spec.TransformParameterSpec) null));
        var reference = factory.newReference(uri, factory.newDigestMethod(DigestMethod.SHA256, null), transforms, null, null);
        var signedInfo = factory.newSignedInfo(factory.newCanonicalizationMethod(
            CanonicalizationMethod.INCLUSIVE_11, (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null),
            factory.newSignatureMethod(SignatureMethod.RSA_SHA256, null), List.of(reference));

        var signing = new DOMSignContext(key.getPrivate(), root);
        signing.setDefaultNamespacePrefix("ds");
        if (fragment)
            signing.setIdAttributeNS(payload, null, "Id");
        signing.setURIDereferencer((referenceUri, context) -> {
            if (!uri.equals(referenceUri.getURI())) {
                throw new URIReferenceException("Unexpected reference URI");
            }
            return factory.getURIDereferencer().dereference(referenceUri, context);
        });
        factory.newXMLSignature(signedInfo, null).sign(signing);
        var xmlPath = output.resolve(fragment ? "fragment-reference.xml" : "same-document.xml");
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(document), new StreamResult(xmlPath.toFile()));

        var parsed = builder.parse(xmlPath.toFile());
        var signature = (Element) parsed.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature").item(0);
        var validation = new DOMValidateContext(key.getPublic(), signature);
        if (fragment)
            validation.setIdAttributeNS((Element) parsed.getElementsByTagNameNS("urn:xmlsecurity:test", "Payload").item(0), null, "Id");
        validation.setURIDereferencer(signing.getURIDereferencer());
        validation.setProperty("org.jcp.xml.dsig.secureValidation", true);
        validation.setProperty("javax.xml.crypto.dsig.cacheReference", true);
        var verified = factory.unmarshalXMLSignature(validation);
        if (!verified.validate(validation)) {
            throw new IllegalStateException("Generated signature failed independent verification after serialization");
        }

        var checkedReference = verified.getSignedInfo().getReferences().getFirst();
        try (var digestInput = checkedReference.getDigestInputStream()) {
            System.out.println("Reference octets: " + new String(digestInput.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
        }

        Files.writeString(output.resolve(fragment ? "fragment-key.pem" : "public-key.pem"), "-----BEGIN PUBLIC KEY-----\n"
            + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(key.getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----\n");
        System.out.println("Generated and verified fixture with " + factory.getProvider());
    }
}
