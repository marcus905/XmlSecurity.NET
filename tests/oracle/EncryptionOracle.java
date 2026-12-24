import java.nio.file.Files;
import java.nio.file.Path;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.xml.security.Init;
import org.apache.xml.security.encryption.XMLCipher;

class EncryptionOracle {
    private static final String ENC = "http://www.w3.org/2001/04/xmlenc#";
    private static final String[] RECIPIENTS = {"First", "Second"};

    public static void main(String[] args) throws Exception {
        Init.init();
        byte[] testKey = new byte[32];
        for (int i = 0; i < testKey.length; i++) testKey[i] = (byte)i;
        var key = new SecretKeySpec(testKey, "AES");
        var parser = DocumentBuilderFactory.newInstance();
        parser.setNamespaceAware(true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        parser.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var builder = parser.newDocumentBuilder();
        var input = Path.of(args[1]);
        var output = Path.of(args[2]);
        if (args[0].equals("--wrap-content") || args[0].equals("--wrap-recipients")) {
            var document = builder.newDocument();
            boolean named = args[0].equals("--wrap-recipients");
            String type = named ? args[3] : "Content";
            var contentGenerator = javax.crypto.KeyGenerator.getInstance("AES");
            contentGenerator.init(256);
            var contentKey = contentGenerator.generateKey();
            var info = new org.apache.xml.security.keys.KeyInfo(document);
            var factory = java.security.KeyFactory.getInstance("RSA");
            for (int i = 0; i < (named ? RECIPIENTS.length : 1); i++) {
                var recipient = factory.generatePublic(
                    new java.security.spec.X509EncodedKeySpec(readPem(Path.of(args[(named ? 4 : 3) + i]))));
                var wrapping = XMLCipher.getInstance(XMLCipher.RSA_OAEP_11, null,
                    javax.xml.crypto.dsig.DigestMethod.SHA256);
                wrapping.init(XMLCipher.WRAP_MODE, recipient);
                var wrapped = wrapping.encryptKey(document, contentKey,
                    "http://www.w3.org/2009/xmlenc11#mgf1sha256", null);
                if (named)
                    wrapped.setRecipient(RECIPIENTS[i]);
                info.add(wrapped);
            }
            var cipher = XMLCipher.getInstance(XMLCipher.AES_256_GCM);
            cipher.init(XMLCipher.ENCRYPT_MODE, contentKey);
            try (var source = Files.newInputStream(input)) {
                var data = cipher.encryptData(document, ENC + type, source);
                data.setKeyInfo(info);
                document.appendChild(cipher.martial(document, data));
            }
            TransformerFactory.newInstance().newTransformer().transform(
                new DOMSource(document), new StreamResult(output.toFile()));
        } else if (args[0].equals("--unwrap-content") || args[0].equals("--unwrap-recipient")) {
            var recipient = java.security.KeyFactory.getInstance("RSA").generatePrivate(
                new java.security.spec.PKCS8EncodedKeySpec(readPem(Path.of(args[3]))));
            var root = builder.parse(input.toFile()).getDocumentElement();
            var cipher = XMLCipher.getInstance();
            cipher.setSecureValidation(true);
            if (args[0].equals("--unwrap-recipient")) {
                if (!root.getAttribute("Type").equals(ENC + args[5]))
                    throw new IllegalStateException("Unexpected EncryptedData type");
                var unwrap = XMLCipher.getInstance();
                unwrap.setSecureValidation(true);
                unwrap.init(XMLCipher.UNWRAP_MODE, recipient);
                var candidates = root.getElementsByTagNameNS(ENC, "EncryptedKey");
                org.apache.xml.security.encryption.EncryptedKey selected = null;
                var names = new java.util.HashSet<String>();
                for (int i = 0; i < candidates.getLength(); i++) {
                    var wrapped = unwrap.loadEncryptedKey((org.w3c.dom.Element)candidates.item(i));
                    if (!names.add(wrapped.getRecipient()))
                        throw new IllegalStateException("Duplicate recipient");
                    if (args[4].equals(wrapped.getRecipient()))
                        selected = wrapped;
                }
                if (!names.equals(java.util.Set.of(RECIPIENTS)) || selected == null)
                    throw new IllegalStateException("Expected exactly the two named recipients");
                cipher.init(XMLCipher.DECRYPT_MODE, unwrap.decryptKey(selected, XMLCipher.AES_256_GCM));
            } else {
                cipher.init(XMLCipher.DECRYPT_MODE, null);
                cipher.setKEK(recipient);
            }
            Files.write(output, cipher.decryptToByteArray(root));
        } else if (args[0].equals("--encrypt")) {
            var document = builder.newDocument();
            var cipher = XMLCipher.getInstance(XMLCipher.AES_256_GCM);
            cipher.init(XMLCipher.ENCRYPT_MODE, key);
            try (var source = Files.newInputStream(input)) {
                var data = cipher.encryptData(document, "http://www.w3.org/2001/04/xmlenc#Element", source);
                document.appendChild(cipher.martial(document, data));
            }
            TransformerFactory.newInstance().newTransformer().transform(
                new DOMSource(document), new StreamResult(output.toFile()));
        } else if (args[0].equals("--decrypt")) {
            var cipher = XMLCipher.getInstance();
            cipher.init(XMLCipher.DECRYPT_MODE, key);
            Files.write(output, cipher.decryptToByteArray(builder.parse(input.toFile()).getDocumentElement()));
        } else {
            throw new IllegalArgumentException("Expected --encrypt or --decrypt");
        }
    }
    private static byte[] readPem(Path path) throws Exception {
        String pem = Files.readString(path).replaceAll("-----[^\r\n]+-----", "");
        return java.util.Base64.getMimeDecoder().decode(pem);
    }
}
