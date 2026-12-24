import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.time.Instant;
import java.util.Date;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.bouncycastle.asn1.ocsp.BasicOCSPResponse;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.operator.jcajce.*;
import org.bouncycastle.tsp.*;
import org.bouncycastle.util.CollectionStore;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.*;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource;
import eu.europa.esig.dss.spi.x509.revocation.ocsp.ExternalResourcesOCSPSource;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import eu.europa.esig.dss.xades.validation.XAdESSignature;
import eu.europa.esig.dss.xades.validation.XMLDocumentValidator;
import org.w3c.dom.Element;

class GenerateXadesLtFixtures {
    private static final String XADES = "http://uri.etsi.org/01903/v1.3.2#";
    private static final String XADES141 = "http://uri.etsi.org/01903/v1.4.1#";
    private static final String EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
    private static final String INCLUSIVE = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

    private record Identity(KeyPair keys, X509CertificateHolder certificate) {
        CertificateToken token() throws Exception {
            return new CertificateToken(new JcaX509CertificateConverter().getCertificate(certificate));
        }
    }

    private record TimestampAuthority(Identity issuer, Identity signer, TSPSource source) {}

    public static void main(String[] args) throws Exception {
        var output = Path.of(args[0]);
        String mode = args.length == 2 ? args[1] : "";
        boolean upgrade = mode.equals("--augmentation-t");
        boolean renew = mode.equals("--renew-archive");
        boolean archive = renew || mode.equals("--archive");
        boolean multiple = upgrade || archive || mode.equals("--multiple");
        SignatureLevel precursor = mode.equals("--augmentation") ? SignatureLevel.XAdES_BASELINE_B
            : upgrade ? SignatureLevel.XAdES_BASELINE_T : null;
        if (mode.equals("--verify-augmentation") || mode.equals("--verify-augmentation-t") ||
                mode.equals("--verify-archive") || mode.equals("--verify-renewal")) {
            verifyAugmented(output, mode.equals("--verify-augmentation-t"),
                mode.equals("--verify-archive") || mode.equals("--verify-renewal"), mode.equals("--verify-renewal"));
            return;
        }
        var now = Instant.now();
        var root = issue("Fixture Root", 1, null, now, true, false);
        var issuer = issue("Fixture Signing CA", 2, root, now, true, false);
        var tsaIssuer = issue("Fixture Timestamp CA", 3, root, now, true, false);
        var signer = issue("Fixture Signer", 4, issuer, now, false, false);
        var tsa = issue("Fixture Timestamp Signer", 5, tsaIssuer, now, false, true);
        var secondIssuer = multiple ? issue("Fixture Second Timestamp CA", 6, root, now, true, false) : null;
        var secondTsa = multiple ? issue("Fixture Second Timestamp Signer", 7, secondIssuer, now, false, true) : null;

        var trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(root.token());
        String stem = renew ? "xades-renew" : archive ? "xades-archive" : upgrade ? "xades-upgrade" : precursor != null ? "xades-augment"
            : multiple ? "xades-lt-multiple" : "xades-lt";
        if (precursor != null || archive)
            Files.write(output.resolve(stem + "-root.cer"), root.certificate().getEncoded());
        var adjunct = new CommonCertificateSource();
        adjunct.addCertificate(issuer.token());
        adjunct.addCertificate(tsaIssuer.token());
        if (multiple)
            adjunct.addCertificate(secondIssuer.token());
        var certificates = new CommonCertificateVerifier(true);
        certificates.setTrustedCertSources(trusted);
        certificates.setAdjunctCertSources(adjunct);
        var service = new XAdESService(certificates);
        var authorities = new ArrayList<TimestampAuthority>();
        authorities.add(new TimestampAuthority(tsaIssuer, tsa, timestampSource(tsa, now.minusSeconds(10))));
        if (multiple)
            authorities.add(new TimestampAuthority(secondIssuer, secondTsa, timestampSource(secondTsa, now.minusSeconds(5))));

        var crls = new ArrayList<>(List.of(crl(root, now), crl(issuer, now), crl(tsaIssuer, now)));
        if (multiple)
            crls.add(crl(secondIssuer, now));
        certificates.setCrlSource(new ExternalResourcesCRLSource(crls.toArray(DSSDocument[]::new)));
        sign(output, stem + "-crl", signer, service, trusted, now, false, authorities, precursor, archive, renew);
        certificates.setCrlSource(null);
        var responses = new ArrayList<>(List.of(
            multiple ? ocsp(root, now, issuer, tsaIssuer, secondIssuer) : ocsp(root, now, issuer, tsaIssuer),
            ocsp(issuer, now, signer), ocsp(tsaIssuer, now, tsa)));
        if (multiple)
            responses.add(ocsp(secondIssuer, now, secondTsa));
        certificates.setOcspSource(new ExternalResourcesOCSPSource(responses.toArray(DSSDocument[]::new)));
        sign(output, stem + "-ocsp", signer, service, trusted, now, true, authorities, precursor, archive, renew);
    }

    private static void sign(Path output, String name, Identity signer, XAdESService service,
                             CommonTrustedCertificateSource trusted, Instant now, boolean detached,
                             List<TimestampAuthority> authorities, SignatureLevel precursor, boolean archive, boolean renew) throws Exception {
        boolean multiple = authorities.size() == 2;
        var parameters = new XAdESSignatureParameters();
        parameters.setSignatureLevel(precursor != null ? precursor
            : multiple ? SignatureLevel.XAdES_BASELINE_T : SignatureLevel.XAdES_BASELINE_LT);
        parameters.setSignaturePackaging(detached ? SignaturePackaging.DETACHED : SignaturePackaging.ENVELOPED);
        parameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
        parameters.setSignKeyInfo(false);
        parameters.setSigningCertificate(signer.token());
        parameters.setCertificateChain(List.of(signer.token()));
        parameters.bLevel().setSigningDate(Date.from(now.minusSeconds(60)));
        parameters.bLevel().setTrustAnchorBPPolicy(false);
        DSSDocument payload = detached ? new FileDocument(output.resolve("detached-payload.bin").toFile())
            : new InMemoryDocument("<Payload>synthetic evidence</Payload>".getBytes(StandardCharsets.UTF_8),
                "payload.xml", MimeTypeEnum.XML);
        List<DSSDocument> payloads = (precursor != null || archive) && detached ? augmentationAttachments(output) : List.of(payload);
        var signing = Signature.getInstance("SHA256withRSA");
        service.setTspSource(authorities.getFirst().source());
        signing.initSign(signer.keys().getPrivate());
        signing.update((payloads.size() == 1 ? service.getDataToSign(payload, parameters)
            : service.getDataToSign(payloads, parameters)).getBytes());
        var xml = output.resolve(name + ".xml");
        var value = new SignatureValue(SignatureAlgorithm.RSA_SHA256, signing.sign());
        var signed = payloads.size() == 1 ? service.signDocument(payload, parameters, value)
            : service.signDocument(payloads, parameters, value);
        if (multiple) {
            service.setTspSource(authorities.get(1).source());
            signed = service.extendDocument(signed, extension(SignatureLevel.XAdES_BASELINE_T, detached, payloads));
        }
        if (precursor != null) {
            signed.save(output.resolve(name + (precursor == SignatureLevel.XAdES_BASELINE_B ? "-bb.xml" : "-bt.xml")).toString());
        }
        if (multiple || precursor != null) {
            signed = service.extendDocument(signed, extension(SignatureLevel.XAdES_BASELINE_LT, detached, payloads));
        }
        signed.save(xml.toString());

        var verification = new CommonCertificateVerifier(true);
        verification.setTrustedCertSources(trusted);
        var validator = new XMLDocumentValidator(new FileDocument(xml.toFile()));
        validator.setCertificateVerifier(verification);
        if (detached)
            validator.setDetachedContents(payloads);
        verify(validator, name, authorities.size());
        if (multiple) {
            linkTimestampEvidence(xml, authorities, detached);
            var linked = new XMLDocumentValidator(new FileDocument(xml.toFile()));
            linked.setCertificateVerifier(verification);
            if (detached)
                linked.setDetachedContents(payloads);
            verify(linked, name + " with explicit links", authorities.size());
            if (archive) {
                var imprint = archiveDigest(linked, EXCLUSIVE);
                var token = timestampSource(authorities.getFirst().signer(), now.minusSeconds(1), 100)
                    .getTimeStampResponse(DigestAlgorithm.SHA512, imprint.getValue());
                if (renew) {
                    appendFixtureArchive(xml, token.getBytes());
                    var archived = new XMLDocumentValidator(new FileDocument(xml.toFile()));
                    archived.setCertificateVerifier(verification);
                    if (detached)
                        archived.setDetachedContents(payloads);
                    verify(archived, name + " existing archive", 2, SignatureLevel.XAdES_BASELINE_LTA, 1);
                    imprint = archiveDigest(archived, INCLUSIVE);
                    token = timestampSource(authorities.get(1).signer(), now, 200)
                        .getTimeStampResponse(DigestAlgorithm.SHA512, imprint.getValue());
                }
                Files.write(output.resolve(name + ".tst"), token.getBytes());
                Files.write(output.resolve(name + ".imprint"), imprint.getValue());
            }
        }
        Files.write(output.resolve(name + ".cer"), signer.certificate().getEncoded());
        if (precursor == null && !archive)
            writeEvidenceManifest(xml, output.resolve(name + ".sha256"));
    }

    private static List<DSSDocument> augmentationAttachments(Path directory) {
        return List.of(new FileDocument(directory.resolve("detached-payload.xml").toFile()),
            new FileDocument(directory.resolve("detached-payload.bin").toFile()));
    }

    private static void verifyAugmented(Path directory, boolean upgrade, boolean archive, boolean renew) throws Exception {
        String stem = renew ? "xades-renew" : archive ? "xades-archive" : upgrade ? "xades-upgrade" : "xades-augment";
        var factory = CertificateFactory.getInstance("X.509");
        var trusted = new CommonTrustedCertificateSource();
        try (var source = Files.newInputStream(directory.resolve(stem + "-root.cer"))) {
            trusted.addCertificate(new CertificateToken((java.security.cert.X509Certificate)factory.generateCertificate(source)));
        }
        var certificates = new CommonCertificateVerifier(true);
        certificates.setTrustedCertSources(trusted);
        for (String name : List.of(stem + "-crl", stem + "-ocsp")) {
            var input = directory.resolve(name + (archive ? ".xml" : upgrade ? "-bt.xml" : "-bb.xml"));
            var output = directory.resolve(name + "-managed.xml");
            var original = new XMLDocumentValidator(new FileDocument(input.toFile()));
            original.setCertificateVerifier(certificates);
            var validator = new XMLDocumentValidator(new FileDocument(output.toFile()));
            validator.setCertificateVerifier(certificates);
            boolean detached = name.endsWith("ocsp");
            if (detached) {
                var attachments = augmentationAttachments(directory);
                original.setDetachedContents(attachments);
                validator.setDetachedContents(attachments);
            }
            verify(original, name + " precursor", upgrade || archive ? 2 : 0,
                renew ? SignatureLevel.XAdES_BASELINE_LTA : archive ? SignatureLevel.XAdES_BASELINE_LT
                    : upgrade ? SignatureLevel.XAdES_BASELINE_T : SignatureLevel.XAdES_BASELINE_B, renew ? 1 : 0);
            verify(validator, name + " managed augmentation", upgrade || archive ? 2 : 1,
                archive ? SignatureLevel.XAdES_BASELINE_LTA : SignatureLevel.XAdES_BASELINE_LT, renew ? 2 : archive ? 1 : 0);
            var before = ((XAdESSignature)original.getSignatures().getFirst()).getReferences();
            var after = ((XAdESSignature)validator.getSignatures().getFirst()).getReferences();
            if (before.size() != (detached ? 3 : 2) || before.size() != after.size())
                throw new IllegalStateException("DSS reported an unexpected signed reference count");
            for (int i = 0; i < before.size(); i++)
                if (!before.get(i).getURI().equals(after.get(i).getURI()) ||
                        !Arrays.equals(before.get(i).getReferencedBytes(), after.get(i).getReferencedBytes()))
                    throw new IllegalStateException("DSS detected changed reference bytes for " + before.get(i).getURI());
            System.out.println("DSS compared all " + before.size() + " signed reference inputs byte for byte for " + name);
            if (upgrade || archive)
                compareTimestampTokens(input, output);
            if (archive) {
                if (!evidenceDigests(input, false).equals(evidenceDigests(output, true)))
                    throw new IllegalStateException("Baseline LT evidence bytes or order changed");
                System.out.println("All pre-existing timestamp, certificate, and revocation evidence bytes were preserved");
            }
            if (renew)
                compareArchiveToken(input, output);
        }
    }

    private static XAdESSignatureParameters extension(SignatureLevel level, boolean detached, List<DSSDocument> payloads) {
        var parameters = new XAdESSignatureParameters();
        parameters.setSignatureLevel(level);
        parameters.bLevel().setTrustAnchorBPPolicy(false);
        if (detached)
            parameters.setDetachedContents(payloads);
        return parameters;
    }

    private static void verify(XMLDocumentValidator validator, String name, int timestampCount) {
        verify(validator, name, timestampCount, SignatureLevel.XAdES_BASELINE_LT);
    }

    private static void verify(XMLDocumentValidator validator, String name, int timestampCount, SignatureLevel level) {
        verify(validator, name, timestampCount, level, 0);
    }

    private static void verify(XMLDocumentValidator validator, String name, int timestampCount, SignatureLevel level,
                               int archiveCount) {
        var signatures = validator.validateDocument().getDiagnosticData().getSignatures();
        if (signatures.size() != 1 || signatures.getFirst().getSignatureFormat() != level
                || !signatures.getFirst().isSignatureValid()
                || (timestampCount > 0 && !signatures.getFirst().isTLevelTechnicallyValid()))
            throw new IllegalStateException("DSS did not recognize an intact " + level + " signature for " + name);
        var timestamps = signatures.getFirst().getSignatureTimestamps();
        if (timestamps.size() != timestampCount || timestamps.stream().anyMatch(timestamp ->
                !timestamp.isMessageImprintDataIntact() || !timestamp.isSignatureIntact()))
            throw new IllegalStateException("DSS did not verify both timestamp checks for " + name);
        if (level == SignatureLevel.XAdES_BASELINE_LTA) {
            var stamps = signatures.getFirst().getArchiveTimestamps();
            if (stamps.size() != archiveCount || stamps.stream().anyMatch(stamp ->
                    !stamp.isMessageImprintDataIntact() || !stamp.isSignatureIntact()))
                throw new IllegalStateException("DSS rejected the archive timestamp for " + name);
            System.out.println("DSS verified " + archiveCount + " archive imprint(s) and token signature(s) for " + name);
        }
        System.out.println("DSS diagnosed intact " + level + " and verified " + timestampCount + " timestamp(s) for " + name);
    }

    private static DSSMessageDigest archiveDigest(XMLDocumentValidator validator, String canonicalization) {
        var signature = (XAdESSignature)validator.getSignatures().getFirst();
        return signature.getTimestampSource().getArchiveTimestampData(DigestAlgorithm.SHA512, canonicalization);
    }

    private static void appendFixtureArchive(Path xml, byte[] token) throws Exception {
        var document = parse(xml);
        var unsigned = document.getElementsByTagNameNS(XADES, "UnsignedSignatureProperties").item(0);
        var archive = document.createElementNS(XADES141, "xades141:ArchiveTimeStamp");
        archive.setAttribute("Id", "fixture-archive-first");
        var method = document.createElementNS("http://www.w3.org/2000/09/xmldsig#", "ds:CanonicalizationMethod");
        method.setAttribute("Algorithm", EXCLUSIVE);
        archive.appendChild(method);
        var value = document.createElementNS(XADES, "xades:EncapsulatedTimeStamp");
        value.setTextContent(Base64.getEncoder().encodeToString(token));
        archive.appendChild(value);
        unsigned.appendChild(archive);
        var stamps = document.getElementsByTagNameNS(XADES, "SignatureTimeStamp");
        String firstSigner = "#" + ((Element)stamps.item(0)).getAttribute("Id");
        var groups = document.getElementsByTagNameNS(XADES141, "TimeStampValidationData");
        for (int i = 0; i < groups.getLength(); i++) {
            var group = (Element)groups.item(i);
            if (firstSigner.equals(group.getAttribute("URI"))) {
                var archiveData = (Element)group.cloneNode(true);
                archiveData.setAttribute("Id", "fixture-archive-evidence");
                archiveData.removeAttribute("URI");
                unsigned.appendChild(archiveData);
                TransformerFactory.newInstance().newTransformer().transform(new DOMSource(document), new StreamResult(xml.toFile()));
                return;
            }
        }
        throw new IllegalStateException("Missing the archive TSA's validation evidence");
    }

    private static void compareArchiveToken(Path before, Path after) throws Exception {
        var original = parse(before).getElementsByTagNameNS(XADES141, "ArchiveTimeStamp");
        var renewed = parse(after).getElementsByTagNameNS(XADES141, "ArchiveTimeStamp");
        if (original.getLength() != 1 || renewed.getLength() != 2)
            throw new IllegalStateException("Unexpected archive timestamp count");
        var first = (Element)original.item(0);
        var second = (Element)renewed.item(0);
        var firstToken = (Element)first.getElementsByTagNameNS(XADES, "EncapsulatedTimeStamp").item(0);
        var secondToken = (Element)second.getElementsByTagNameNS(XADES, "EncapsulatedTimeStamp").item(0);
        if (!first.getAttribute("Id").equals(second.getAttribute("Id")) ||
                !Arrays.equals(readEncapsulated(firstToken), readEncapsulated(secondToken)))
            throw new IllegalStateException("The earlier archive timestamp changed");
        System.out.println("The earlier archive timestamp ID and encoded token were preserved");
    }

    private static void compareTimestampTokens(Path before, Path after) throws Exception {
        var original = parse(before).getElementsByTagNameNS(XADES, "SignatureTimeStamp");
        var augmented = parse(after).getElementsByTagNameNS(XADES, "SignatureTimeStamp");
        if (original.getLength() != 2 || original.getLength() != augmented.getLength())
            throw new IllegalStateException("The number of timestamp containers changed");
        for (int i = 0; i < original.getLength(); i++) {
            var first = (Element)original.item(i);
            var second = (Element)augmented.item(i);
            var firstToken = (Element)first.getElementsByTagNameNS(XADES, "EncapsulatedTimeStamp").item(0);
            var secondToken = (Element)second.getElementsByTagNameNS(XADES, "EncapsulatedTimeStamp").item(0);
            if (!first.getAttribute("Id").equals(second.getAttribute("Id")) ||
                    !Arrays.equals(readEncapsulated(firstToken), readEncapsulated(secondToken)))
                throw new IllegalStateException("An existing timestamp changed");
        }
        System.out.println("Both timestamp IDs and encoded tokens were preserved");
    }

    private static org.w3c.dom.Document parse(Path xml) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        return factory.newDocumentBuilder().parse(xml.toFile());
    }

    private static void linkTimestampEvidence(Path xml, List<TimestampAuthority> authorities, boolean ocsp)
            throws Exception {
        var document = parse(xml);
        var timestamps = document.getElementsByTagNameNS(XADES, "SignatureTimeStamp");
        var groups = document.getElementsByTagNameNS(XADES141, "TimeStampValidationData");
        if (timestamps.getLength() != 2 || groups.getLength() != 1)
            throw new IllegalStateException("Expected two DSS timestamps and a single DSS validation data container");
        var combined = (Element)groups.item(0);
        String revocationName = ocsp ? "EncapsulatedOCSPValue" : "EncapsulatedCRLValue";
        if (combined.getElementsByTagNameNS(XADES, "EncapsulatedX509Certificate").getLength() != 4 ||
                combined.getElementsByTagNameNS(XADES, revocationName).getLength() != 2)
            throw new IllegalStateException("Expected two distinct TSA chains and their revocation values");

        // DSS emits one shared container. Split its values by verified fixture identity and put explicit
        // links in reverse order after the signature-level values to exercise non-adjacent URI lookup.
        var linkedSigners = new java.util.HashSet<X509CertificateHolder>();
        for (int i = timestamps.getLength() - 1; i >= 0; i--) {
            var timestamp = (Element)timestamps.item(i);
            var token = new TimeStampToken(new CMSSignedData(readEncapsulated(
                (Element)timestamp.getElementsByTagNameNS(XADES, "EncapsulatedTimeStamp").item(0))));
            var tsa = token.getCertificates().getMatches(null).stream()
                .filter(token.getSID()::match).findFirst().orElseThrow();
            if (!linkedSigners.add(tsa))
                throw new IllegalStateException("The fixture expects independent TSA signers");
            var authority = authorities.stream().filter(candidate -> candidate.signer().certificate().equals(tsa))
                .findFirst().orElseThrow();
            var scoped = (Element)combined.cloneNode(true);
            scoped.setAttribute("Id", combined.getAttribute("Id") + "-" + (i + 1));
            scoped.setAttribute("URI", "#" + timestamp.getAttribute("Id"));
            var certificates = scoped.getElementsByTagNameNS(XADES, "EncapsulatedX509Certificate");
            for (int j = certificates.getLength() - 1; j >= 0; j--) {
                var element = (Element)certificates.item(j);
                var certificate = new X509CertificateHolder(readEncapsulated(element));
                if (!certificate.equals(tsa) && !certificate.equals(authority.issuer().certificate()))
                    element.getParentNode().removeChild(element);
            }
            var revocations = scoped.getElementsByTagNameNS(XADES, revocationName);
            for (int j = revocations.getLength() - 1; j >= 0; j--) {
                var element = (Element)revocations.item(j);
                byte[] bytes = readEncapsulated(element);
                boolean matches = ocsp
                    ? Arrays.stream(readBasicOcsp(bytes).getResponses()).anyMatch(response ->
                        response.getCertID().getSerialNumber().equals(tsa.getSerialNumber()))
                    : new X509CRLHolder(bytes).getIssuer().equals(authority.issuer().certificate().getSubject());
                if (!matches)
                    element.getParentNode().removeChild(element);
            }
            if (certificates.getLength() != 2 || revocations.getLength() != 1)
                throw new IllegalStateException("Unexpected certificate or revocation partition");
            combined.getParentNode().insertBefore(scoped, combined);
        }
        combined.getParentNode().removeChild(combined);
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(document), new StreamResult(xml.toFile()));
    }

    private static BasicOCSPResp readBasicOcsp(byte[] bytes) throws Exception {
        var sequence = ASN1Sequence.getInstance(bytes);
        if (sequence.getObjectAt(0) instanceof ASN1Enumerated)
            return (BasicOCSPResp)new OCSPResp(bytes).getResponseObject();
        return new BasicOCSPResp(BasicOCSPResponse.getInstance(sequence));
    }

    private static byte[] readEncapsulated(Element value) {
        return Base64.getMimeDecoder().decode(value.getTextContent());
    }

    private static void writeEvidenceManifest(Path xml, Path output) throws Exception {
        Files.write(output, evidenceDigests(xml, false), StandardCharsets.US_ASCII);
    }

    private static List<String> evidenceDigests(Path xml, boolean omitArchiveToken) throws Exception {
        var document = parse(xml);
        var evidenceNames = Set.of("EncapsulatedTimeStamp", "EncapsulatedX509Certificate",
            "EncapsulatedCRLValue", "EncapsulatedOCSPValue");
        var nodes = document.getElementsByTagNameNS(XADES, "*");
        var lines = new ArrayList<String>();
        var hash = MessageDigest.getInstance("SHA-256");
        var archiveNodes = document.getElementsByTagNameNS(XADES141, "ArchiveTimeStamp");
        var lastArchive = archiveNodes.getLength() == 0 ? null : archiveNodes.item(archiveNodes.getLength() - 1);
        for (int i = 0; i < nodes.getLength(); i++) {
            var node = nodes.item(i);
            if (evidenceNames.contains(node.getLocalName())) {
                var parent = node.getParentNode();
                if (omitArchiveToken && parent == lastArchive)
                    continue;
                var bytes = Base64.getMimeDecoder().decode(node.getTextContent());
                lines.add(HexFormat.of().withUpperCase().formatHex(hash.digest(bytes)));
            }
        }
        return lines;
    }

    private static TSPSource timestampSource(Identity tsa, Instant time) throws Exception {
        return timestampSource(tsa, time, 0);
    }

    private static TSPSource timestampSource(Identity tsa, Instant time, long firstSerial) throws Exception {
        var generator = timestampGenerator(tsa);
        var serial = new AtomicLong(firstSerial);
        return (algorithm, digest) -> {
            try {
                var request = new TimeStampRequestGenerator();
                request.setCertReq(true);
                var token = generator.generate(request.generate(new ASN1ObjectIdentifier(algorithm.getOid()), digest),
                    BigInteger.valueOf(serial.incrementAndGet()), Date.from(time));
                return new TimestampBinary(token.getEncoded("DER"));
            } catch (Exception exception) {
                throw new DSSException("Synthetic timestamp generation failed", exception);
            }
        };
    }

    private static Identity issue(String name, long serial, Identity issuer, Instant now, boolean ca, boolean tsa)
            throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var keys = generator.generateKeyPair();
        var subject = new X500Name("CN=" + name);
        var builder = new JcaX509v3CertificateBuilder(issuer == null ? subject : issuer.certificate().getSubject(),
            BigInteger.valueOf(serial), Date.from(now.minusSeconds(86400)), Date.from(now.plusSeconds(86400 * 365L)),
            subject, keys.getPublic());
        var extension = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign
            : KeyUsage.digitalSignature | (tsa ? 0 : KeyUsage.nonRepudiation)));
        builder.addExtension(Extension.subjectKeyIdentifier, false, extension.createSubjectKeyIdentifier(keys.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false, extension.createAuthorityKeyIdentifier(
            issuer == null ? keys.getPublic() : issuer.keys().getPublic()));
        if (issuer != null) {
            var crl = new GeneralName(GeneralName.uniformResourceIdentifier, "https://example.invalid/fixture.crl");
            builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[] {
                new DistributionPoint(new DistributionPointName(new GeneralNames(crl)), null, null)
            }));
            var ocsp = new GeneralName(GeneralName.uniformResourceIdentifier, "https://example.invalid/ocsp");
            builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(AccessDescription.id_ad_ocsp, ocsp));
        }
        if (tsa)
            builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        return new Identity(keys, builder.build(new JcaContentSignerBuilder("SHA256withRSA")
            .build(issuer == null ? keys.getPrivate() : issuer.keys().getPrivate())));
    }

    private static TimeStampTokenGenerator timestampGenerator(Identity tsa) throws Exception {
        var calculator = new JcaDigestCalculatorProviderBuilder().build();
        var signing = new JcaContentSignerBuilder("SHA256withRSA").build(tsa.keys().getPrivate());
        var generator = new TimeStampTokenGenerator(new JcaSignerInfoGeneratorBuilder(calculator)
            .build(signing, tsa.certificate()), calculator.get(new AlgorithmIdentifier(
                new ASN1ObjectIdentifier(DigestAlgorithm.SHA256.getOid()))), new ASN1ObjectIdentifier("1.3.6.1.4.1.32473.1"));
        generator.addCertificates(new CollectionStore<>(List.of(tsa.certificate())));
        return generator;
    }

    private static DSSDocument crl(Identity issuer, Instant now) throws Exception {
        var builder = new X509v2CRLBuilder(issuer.certificate().getSubject(), Date.from(now.minusSeconds(2)));
        builder.setNextUpdate(Date.from(now.plusSeconds(86400)));
        builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.ONE));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
            new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(issuer.keys().getPublic()));
        var signer = new JcaContentSignerBuilder("SHA256withRSA").build(issuer.keys().getPrivate());
        return new InMemoryDocument(builder.build(signer).getEncoded());
    }

    private static DSSDocument ocsp(Identity issuer, Instant now, Identity... subjects) throws Exception {
        var principal = new javax.security.auth.x500.X500Principal(issuer.certificate().getSubject().getEncoded());
        var builder = new JcaBasicOCSPRespBuilder(principal);
        var digest = new JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1);
        for (var subject : subjects)
            builder.addResponse(new CertificateID(digest, issuer.certificate(), subject.certificate().getSerialNumber()),
                CertificateStatus.GOOD, Date.from(now.minusSeconds(2)), Date.from(now.plusSeconds(86400)));
        var signer = new JcaContentSignerBuilder("SHA256withRSA").build(issuer.keys().getPrivate());
        var basic = builder.build(signer, new X509CertificateHolder[] { issuer.certificate() }, Date.from(now.minusSeconds(2)));
        return new InMemoryDocument(new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).getEncoded());
    }
}
