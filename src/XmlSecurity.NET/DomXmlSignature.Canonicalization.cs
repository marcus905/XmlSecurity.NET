using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;
using XmlSecurity.NET.Transforms;

namespace XmlSecurity.NET;

public static partial class DomXmlSignature
{
    internal const string CanonicalXml10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    private const string CanonicalXml10WithComments = CanonicalXml10 + "#WithComments";
    private const string ExclusiveWithComments = Exclusive + "WithComments";

    private readonly record struct Canonicalization(string Algorithm, string? PrefixList = null);

    internal static byte[] CanonicalizeSignatureElement(XmlElement element, XmlElement method) =>
        CanonicalizeComplete(element.OwnerDocument, element, ReadCanonicalization(method), reference: false);

    private static Canonicalization ReadCanonicalization(XmlElement element)
    {
        string algorithm = element.GetAttribute("Algorithm");
        switch (algorithm)
        {
            case CanonicalXml11.Algorithm:
            case CanonicalXml11.AlgorithmWithComments:
            case CanonicalXml10:
            case CanonicalXml10WithComments:
                RequireAlgorithm(element, algorithm);
                return new(algorithm);
            case Exclusive:
            case ExclusiveWithComments:
                var parameters = Elements(element);
                if (parameters.Length == 0)
                    return new(algorithm);
                if (parameters.Length != 1 || !Is(parameters[0], Exclusive, "InclusiveNamespaces"))
                    throw new CryptographicException("Expected an Exclusive C14N InclusiveNamespaces parameter.");
                var prefixes = parameters[0];
                var list = prefixes.GetAttributeNode("PrefixList")
                    ?? throw new CryptographicException("Missing InclusiveNamespaces PrefixList.");
                if (Elements(prefixes).Length != 0 ||
                    prefixes.Attributes.Cast<XmlAttribute>().Any(a => a.NamespaceURI != Xmlns && !ReferenceEquals(a, list)))
                    throw new CryptographicException("Unexpected InclusiveNamespaces parameter content.");

                // Normalize only the runtime argument. SignedInfo retains the original lexical value.
                string[] tokens = list.Value.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
                foreach (string token in tokens)
                {
                    if (token != "#default")
                        XmlConvert.VerifyNCName(token);
                }
                return new(algorithm, string.Join(" ", tokens.Distinct(StringComparer.Ordinal)));
            default:
                throw new CryptographicException("Unsupported canonicalization algorithm.");
        }
    }

    private static byte[] CanonicalizeComplete(XmlDocument document, XmlElement? subtree,
        Canonicalization canonicalization, bool reference, XmlElement? omitSignature = null)
    {
        if (canonicalization.Algorithm is CanonicalXml11.Algorithm or CanonicalXml11.AlgorithmWithComments)
        {
            string algorithm = reference ? CanonicalXml11.Algorithm : canonicalization.Algorithm;
            return subtree is null
                ? CanonicalXml11.Canonicalize(document, algorithm)
                : CanonicalXml11.Canonicalize(subtree, algorithm);
        }

        bool exclusive = canonicalization.Algorithm is Exclusive or ExclusiveWithComments;
        // The supported same-document URIs exclude comments at dereference, before canonicalization.
        bool includeComments = !reference &&
            canonicalization.Algorithm is CanonicalXml10WithComments or ExclusiveWithComments;
        var projection = ProjectDocument(document, subtree, omitSignature, inheritXmlAttributes: !exclusive);
        Transform transform = exclusive
            ? new XmlDsigExcC14NTransform(includeComments, canonicalization.PrefixList)
            : new XmlDsigC14NTransform(includeComments);
        transform.Resolver = null;
        transform.LoadInput(projection);
        using var output = (Stream)transform.GetOutput(typeof(Stream));
        if (output.Length > MaxReferenceBytes)
            throw new CryptographicException("Canonical output exceeds the byte limit.");
        using var bytes = new MemoryStream((int)output.Length);
        output.CopyTo(bytes);
        return bytes.ToArray();
    }

    private static XmlDocument ProjectDocument(XmlDocument document, XmlElement? subtree,
        XmlElement? omitSignature, bool inheritXmlAttributes)
    {
        var projection = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        if (subtree is null)
        {
            foreach (XmlNode child in document.ChildNodes)
                projection.AppendChild(projection.ImportNode(child, deep: true));
        }
        else
        {
            var root = (XmlElement)projection.ImportNode(subtree, deep: true);
            projection.AppendChild(root);
            foreach (var binding in subtree.CreateNavigator()!.GetNamespacesInScope(XmlNamespaceScope.ExcludeXml))
            {
                string name = binding.Key.Length == 0 ? "xmlns" : "xmlns:" + binding.Key;
                if (root.HasAttribute(name))
                    continue;

                var declaration = projection.CreateAttribute(name, Xmlns);
                declaration.Value = binding.Value;
                root.Attributes.Append(declaration);
            }

            if (inheritXmlAttributes)
            {
                foreach (var attribute in CanonicalXml11.InheritedXmlAttributes10(subtree))
                    root.Attributes.Append((XmlAttribute)projection.ImportNode(attribute, deep: true));
            }
        }

        if (omitSignature is null)
            return projection;

        // The caller established that the selected node-set omits exactly the containing Signature.
        var projected = projection.GetElementsByTagName("Signature", Ds);
        int index = 0;
        foreach (XmlElement original in document.GetElementsByTagName("Signature", Ds))
        {
            if (subtree is not null && !Contains(subtree, original))
                continue;
            if (ReferenceEquals(original, omitSignature) && projected[index] is { } omitted)
            {
                omitted.ParentNode!.RemoveChild(omitted);
                return projection;
            }
            index++;
        }
        throw new CryptographicException("The containing Signature is missing from the projection.");
    }
}
