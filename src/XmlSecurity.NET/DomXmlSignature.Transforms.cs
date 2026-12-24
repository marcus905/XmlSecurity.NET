using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.XPath;
using System.Xml.Xsl;
using XmlSecurity.NET.Transforms;

namespace XmlSecurity.NET;

public static partial class DomXmlSignature
{
    internal const string XPathTransform = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    internal const string Base64Transform = Ds + "base64";
    private const int MaxXPathExpressionLength = 512;

    private static IReadOnlyList<XPathNavigator> ApplyNodeFilter(
        XmlElement signature, XmlDocument document, XmlElement filter, IReadOnlyList<XPathNavigator> input)
    {
        switch (filter.GetAttribute("Algorithm"))
        {
            case XPathFilter2.Algorithm:
                return XPathFilter2.Apply(document, input, filter);
            case XPathTransform:
                return ApplyXPath(document, filter, input);
            case Enveloped:
                if (!ReferenceEquals(document, signature.OwnerDocument))
                    throw new CryptographicException("The enveloped transform requires the original signature document.");
                RequireAlgorithm(filter, Enveloped);
                return input.Where(node => !Contains(signature, XPathDomNode.From(node).Node)).ToArray();
            default:
                throw new CryptographicException("Unsupported node-set transform.");
        }
    }

    private static IReadOnlyList<XPathNavigator> ApplyXPath(
        XmlDocument document, XmlElement transform, IReadOnlyList<XPathNavigator> input)
    {
        var parameter = RequireChildren(transform, Ds, "XPath")[0];
        if (parameter.Attributes.Cast<XmlAttribute>().Any(attribute => attribute.NamespaceURI != Xmlns) ||
            parameter.ChildNodes.Cast<XmlNode>().Any(node => node is XmlElement or XmlEntityReference))
            throw new CryptographicException("Expected a text XPath expression with namespace declarations.");

        string source = parameter.InnerText;
        if (string.IsNullOrWhiteSpace(source) || source.Length > MaxXPathExpressionLength)
            throw new CryptographicException("Invalid XPath expression length.");

        // All per-node evaluations share the budget, including nodes returned by here().
        var root = new BoundedXPathNavigator(document.CreateNavigator()!);
        var output = new List<XPathNavigator>();
        try
        {
            var expression = XPathExpression.Compile(source, new SignatureXPathContext(parameter, root, ReferenceEquals(document, parameter.OwnerDocument)));
            foreach (var node in input)
            {
                var current = root.WithPosition(node);
                var singleton = current.Select(".");
                singleton.MoveNext();
                if (ToXPathBoolean(current.Evaluate(expression, singleton)))
                    output.Add(node);
            }
        }
        catch (XPathException exception)
        {
            throw new CryptographicException("Invalid XMLDSIG XPath expression.", exception);
        }

        return output;
    }

    private static bool ToXPathBoolean(object result) => result switch
    {
        bool boolean => boolean,
        double number => number != 0 && !double.IsNaN(number),
        string text => text.Length != 0,
        XPathNodeIterator nodes => nodes.MoveNext(),
        _ => throw new CryptographicException("Unexpected XPath result type.")
    };

    private static byte[] DecodeBase64(IReadOnlyList<XPathNavigator> nodes)
    {
        // Filters preserve document order. Only XPath text nodes contribute to the octet stream.
        var text = new StringBuilder();
        foreach (var node in nodes)
        {
            if (node.NodeType is XPathNodeType.Text or XPathNodeType.Whitespace or XPathNodeType.SignificantWhitespace)
                text.Append(node.Value);
        }
        return DecodeBase64(Encoding.UTF8.GetBytes(text.ToString()));
    }

    private static byte[] DecodeBase64(ReadOnlySpan<byte> input)
    {
        var encoded = new byte[input.Length];
        var bytes = encoded.AsSpan(0, CompactBase64(input, encoded));
        if (Base64.DecodeFromUtf8InPlace(bytes, out int decoded) != OperationStatus.Done)
            throw new CryptographicException("Invalid Base64 transform input.");
        return bytes[..decoded].ToArray();
    }

    // The destination may start at the same address as the source for in-place compaction.
    private static int CompactBase64(ReadOnlySpan<byte> input, Span<byte> encoded)
    {
        // RFC 2045 discards non-alphabet octets. The runtime decoder validates padding.
        int length = 0;
        foreach (byte value in input)
        {
            if (value is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or
                >= (byte)'0' and <= (byte)'9' or (byte)'+' or (byte)'/' or (byte)'=')
                encoded[length++] = value;
        }

        return length;
    }

    private sealed class SignatureXPathContext : XsltContext
    {
        private readonly HereFunction _here;

        internal SignatureXPathContext(XmlElement parameter, BoundedXPathNavigator root, bool sameDocument)
        {
            var position = parameter.CreateNavigator()!;
            foreach (var (prefix, ns) in position.GetNamespacesInScope(XmlNamespaceScope.All))
            {
                if (prefix.Length != 0)
                    AddNamespace(prefix, ns);
            }
            _here = new HereFunction(root, position, sameDocument);
        }

        public override bool Whitespace => true;
        public override bool PreserveWhitespace(XPathNavigator node) => true;
        public override int CompareDocument(string first, string second) => string.CompareOrdinal(first, second);

        public override string LookupNamespace(string prefix) =>
            prefix.Length == 0 ? "" : base.LookupNamespace(prefix)
                ?? throw new XPathException($"Undeclared XPath prefix '{prefix}'.");

        public override IXsltContextVariable ResolveVariable(string prefix, string name) =>
            throw new XPathException("Variables are unavailable in XMLDSIG XPath.");

        public override IXsltContextFunction ResolveFunction(string prefix, string name, XPathResultType[] args) =>
            prefix.Length == 0 && name == "here" && args.Length == 0
                ? _here
                : throw new XPathException("Unknown XMLDSIG XPath function.");

        private sealed class HereFunction(BoundedXPathNavigator root, XPathNavigator position, bool sameDocument) : IXsltContextFunction
        {
            public int Minargs => 0;
            public int Maxargs => 0;
            public XPathResultType ReturnType => XPathResultType.NodeSet;
            public XPathResultType[] ArgTypes => [];

            public object Invoke(XsltContext context, object[] args, XPathNavigator docContext) =>
                sameDocument ? root.WithPosition(position).Select(".")
                    : throw new XPathException("here() requires the expression to be in the input document.");
        }
    }
}
