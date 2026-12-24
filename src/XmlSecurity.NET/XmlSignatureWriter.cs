using System.Security.Cryptography;
using System.Text;
using System.Xml;
using static XmlSecurity.NET.DomXmlSignature;

namespace XmlSecurity.NET;

internal static class XmlSignatureWriter
{
    internal static XmlElement Add(XmlNode parent, string name, string ns = Ds)
    {
        var document = parent as XmlDocument ?? parent.OwnerDocument!;
        var child = document.CreateElement(ns == Ds ? "ds" : "xades", name, ns);
        parent.AppendChild(child);
        return child;
    }

    internal static void Declare(XmlElement element, string prefix, string namespaceUri)
    {
        var declaration = element.OwnerDocument.CreateAttribute("xmlns", prefix, "http://www.w3.org/2000/xmlns/");
        declaration.Value = namespaceUri;
        element.Attributes.Append(declaration);
    }

    internal static XmlElement AddAlgorithm(XmlElement parent, string name, string algorithm)
    {
        var child = Add(parent, name);
        child.SetAttribute("Algorithm", algorithm);
        return child;
    }

    internal static void AddInclusiveNamespaces(XmlElement method, string prefixList)
    {
        var parameters = method.OwnerDocument.CreateElement("ec", "InclusiveNamespaces", Exclusive);
        Declare(parameters, "ec", Exclusive);
        parameters.SetAttribute("PrefixList", prefixList);
        method.AppendChild(parameters);
    }

    internal static XmlElement AddDetachedReference(XmlElement signedInfo, string uri, bool decodeBase64 = false)
    {
        var reference = Add(signedInfo, "Reference");
        reference.SetAttribute("URI", uri);
        if (decodeBase64)
            AddAlgorithm(Add(reference, "Transforms"), "Transform", Base64Transform);
        AddAlgorithm(reference, "DigestMethod", Sha256);
        Add(reference, "DigestValue");
        return reference;
    }

    internal static int WriteDigest(XmlElement signature, XmlElement reference,
        Dictionary<string, ReadOnlyMemory<byte>>? detachedContent = null)
    {
        var result = ProcessReference(signature, reference, detachedContent);
        result.DigestValue.InnerText = Convert.ToBase64String(CryptographicOperations.HashData(result.DigestAlgorithm, result.Octets));
        return result.Octets.Length;
    }

    internal static void WriteReferenceDigests(XmlElement signature, XmlElement signedInfo,
        Dictionary<string, ReadOnlyMemory<byte>>? detachedContent)
    {
        long totalBytes = 0;
        foreach (XmlElement reference in signedInfo.GetElementsByTagName("Reference", Ds))
        {
            totalBytes += WriteDigest(signature, reference, detachedContent);
            CheckReferenceOutputSize(totalBytes);
        }
    }

    internal static void WriteSignatureValue(AsymmetricAlgorithm key, XmlElement signedInfo,
        XmlElement canonicalization, XmlElement signatureValue, string signatureAlgorithm = RsaSha256)
    {
        var algorithm = GetSignatureAlgorithm(signatureAlgorithm);
        signatureValue.InnerText = Convert.ToBase64String(algorithm.Sign(key,
            CanonicalizeSignatureElement(signedInfo, canonicalization)));
    }

    internal static byte[] Serialize(XmlDocument document)
    {
        using var output = new MemoryStream();
        using (var writer = XmlWriter.Create(output, new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            NewLineHandling = NewLineHandling.Entitize
        }))
        {
            document.Save(writer);
        }
        return output.ToArray();
    }
}
