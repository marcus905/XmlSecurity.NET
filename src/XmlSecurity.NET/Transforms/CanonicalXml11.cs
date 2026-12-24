using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.XPath;

namespace XmlSecurity.NET.Transforms;

internal static class CanonicalXml11
{
    internal const string Algorithm = "http://www.w3.org/2006/12/xml-c14n11";
    internal const string AlgorithmWithComments = Algorithm + "#WithComments";
    private const string XmlNamespace = "http://www.w3.org/XML/1998/namespace";
    private const string XmlnsNamespace = "http://www.w3.org/2000/xmlns/";
    private const int MaxOutputCharacters = 8_000_000;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly IComparer<string> CodePointOrder = Comparer<string>.Create(CompareCodePoints);

    internal static byte[] Canonicalize(Stream input, string algorithm)
    {
        bool comments = IncludesComments(algorithm);
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = XmlDomLimits.MaxCharacters
        };
        using var reader = XmlReader.Create(input, settings);
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(reader);
        return CanonicalizeDocument(document, comments);
    }

    internal static byte[] Canonicalize(XmlDocument document, string algorithm) =>
        CanonicalizeDocument(document, IncludesComments(algorithm));

    internal static byte[] Canonicalize(XmlDocument document, IReadOnlyList<XPathNavigator> selection, string algorithm) =>
        CanonicalizeSubset(document, selection, new CanonicalWriter(IncludesComments(algorithm)));

    internal static byte[] Canonicalize10NodeSet(XmlDocument document, IReadOnlyList<XPathNavigator> selection,
        bool comments) =>
        CanonicalizeSubset(document, selection, new CanonicalWriter(comments, version10: true));

    internal static byte[] CanonicalizeExclusiveNodeSet(XmlDocument document, IReadOnlyList<XPathNavigator> selection,
        string? prefixList, bool comments)
    {
        var prefixes = new HashSet<string>(StringComparer.Ordinal);
        if (prefixList is not null)
        {
            foreach (string prefix in prefixList.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                prefixes.Add(prefix == "#default" ? "" : prefix);
        }
        return CanonicalizeSubset(document, selection, new CanonicalWriter(comments, exclusivePrefixes: prefixes));
    }

    private static byte[] CanonicalizeSubset(XmlDocument document, IReadOnlyList<XPathNavigator> selection,
        CanonicalWriter writer)
    {
        if (document.DocumentElement is null)
            throw new CryptographicException("Canonical XML requires a document element.");
        XmlDomLimits.Validate(document, ValidateNamespaceUri);
        var root = document.CreateNavigator()!;
        writer.WriteSubset(root, new NodeSet(root, selection));
        return writer.GetBytes();
    }

    internal static IEnumerable<XmlAttribute> InheritedXmlAttributes10(XmlElement element)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (XmlAttribute attribute in element.Attributes)
        {
            if (attribute.NamespaceURI == XmlNamespace)
                seen.Add(attribute.LocalName);
        }

        for (XmlNode? ancestor = element.ParentNode; ancestor is XmlElement parent; ancestor = parent.ParentNode)
        {
            foreach (XmlAttribute attribute in parent.Attributes)
            {
                if (attribute.NamespaceURI == XmlNamespace && seen.Add(attribute.LocalName))
                    yield return attribute;
            }
        }
    }

    // The entire subtree is selected over its original document, including its namespace axis.
    internal static byte[] Canonicalize(XmlElement subtree, string algorithm)
    {
        var writer = new CanonicalWriter(IncludesComments(algorithm));
        XmlNode root = subtree;
        for (int depth = 0; root.ParentNode is { } parent; depth++)
        {
            if (depth == XmlDomLimits.MaxDepth)
                throw new CryptographicException("Canonical XML 1.1 subtree exceeds the DOM depth limit.");
            root = parent;
        }

        if (root is not XmlDocument document)
            throw new CryptographicException("Canonical XML 1.1 requires the original document for a subtree.");
        XmlDomLimits.Validate(document, ValidateNamespaceUri);
        var bindings = subtree.CreateNavigator()!.GetNamespacesInScope(XmlNamespaceScope.All);
        writer.WriteElement(subtree, new Dictionary<string, string> { ["xml"] = XmlNamespace }, bindings);
        return writer.GetBytes();
    }

    private static byte[] CanonicalizeDocument(XmlDocument document, bool comments)
    {
        if (document.DocumentElement is null)
            throw new CryptographicException("Canonical XML 1.1 requires a document element.");
        XmlDomLimits.Validate(document, ValidateNamespaceUri);
        var writer = new CanonicalWriter(comments);
        writer.WriteDocument(document);
        return writer.GetBytes();
    }

    private static void ValidateNamespaceUri(XmlNode node)
    {
        if (node is XmlAttribute { NamespaceURI: XmlnsNamespace } declaration && declaration.Value.Length != 0)
            CanonicalXmlBase.VerifyAbsoluteNamespaceUri(declaration.Value);
    }

    private static bool IncludesComments(string algorithm) => algorithm switch
    {
        Algorithm => false,
        AlgorithmWithComments => true,
        _ => throw new CryptographicException("Unrecognized Canonical XML 1.1 algorithm.")
    };

    private static int CompareCodePoints(string? first, string? second)
    {
        var left = first.AsSpan().EnumerateRunes();
        var right = second.AsSpan().EnumerateRunes();
        while (left.MoveNext())
        {
            if (!right.MoveNext())
                return 1;
            int order = left.Current.Value.CompareTo(right.Current.Value);
            if (order != 0)
                return order;
        }

        return right.MoveNext() ? -1 : 0;
    }

    private sealed class NodeSet
    {
        private readonly HashSet<XmlNode> _nodes = new(ReferenceEqualityComparer.Instance);
        private readonly Dictionary<XmlElement, SortedDictionary<string, string>> _namespaces =
            new(ReferenceEqualityComparer.Instance);

        internal NodeSet(XPathNavigator root, IReadOnlyList<XPathNavigator> selection)
        {
            int count = selection.Count;
            if (count > XmlDomLimits.MaxNodes)
                throw new CryptographicException("Canonical XML 1.1 selection exceeds the node limit.");

            for (int i = 0; i < count; i++)
            {
                var navigator = selection[i];
                var owner = navigator.Clone();
                owner.MoveToRoot();
                if (!owner.IsSamePosition(root))
                    throw new CryptographicException("Canonical XML 1.1 selection contains a node outside the original document.");

                var position = XPathDomNode.From(navigator);
                if (position.NamespacePrefix is not { } prefix)
                {
                    _nodes.Add(position.Node);
                    continue;
                }

                if (position.Node is not XmlElement element || navigator.Value.Length == 0)
                    throw new CryptographicException("Canonical XML 1.1 selection contains an invalid namespace node.");
                if (!_namespaces.TryGetValue(element, out var bindings))
                {
                    bindings = new SortedDictionary<string, string>(CodePointOrder);
                    _namespaces.Add(element, bindings);
                }

                bindings.TryAdd(prefix, navigator.Value);
            }
        }

        internal bool Contains(XmlNode node) => _nodes.Contains(node);

        internal SortedDictionary<string, string>? Namespaces(XmlElement? element) =>
            element is null ? null : _namespaces.GetValueOrDefault(element);
    }

    private sealed class CanonicalWriter(bool comments, bool version10 = false, IReadOnlySet<string>? exclusivePrefixes = null)
    {
        private readonly StringBuilder _output = new();

        internal byte[] GetBytes() => Utf8.GetBytes(_output.ToString());

        internal void WriteDocument(XmlDocument document)
        {
            bool afterElement = false;
            var bindings = new Dictionary<string, string> { ["xml"] = XmlNamespace };
            foreach (XmlNode child in document.ChildNodes)
            {
                if (child is XmlElement element)
                {
                    WriteElement(element, bindings);
                    afterElement = true;
                }
                else if (child is XmlProcessingInstruction || (comments && child is XmlComment))
                {
                    WriteDocumentMiscellany(child, afterElement);
                }
            }
        }

        internal void WriteSubset(XPathNavigator root, NodeSet subset)
        {
            bool afterElement = false;
            var position = root.Clone();
            if (!position.MoveToFirstChild())
                return;
            do
            {
                var node = XPathDomNode.From(position).Node;
                if (node is XmlElement)
                {
                    WriteSubsetNode(position, subset, null,
                        exclusivePrefixes is null ? null : new Dictionary<string, string?>(StringComparer.Ordinal));
                    afterElement = true;
                }
                else if (subset.Contains(node) && (node is XmlProcessingInstruction || (comments && node is XmlComment)))
                {
                    WriteDocumentMiscellany(node, afterElement);
                }
            } while (position.MoveToNext());
        }

        private void WriteSubsetNode(XPathNavigator position, NodeSet subset, XmlElement? nearestVisible,
            Dictionary<string, string?>? exclusiveUsage)
        {
            var node = XPathDomNode.From(position).Node;
            bool selected = subset.Contains(node);
            if (node is not XmlElement element)
            {
                if (selected)
                {
                    // The navigator groups adjacent text and CDATA into one XPath text node.
                    if (node is XmlCharacterData and not XmlComment)
                        WriteEscaped(position.Value, isAttribute: false);
                    else
                        WriteMiscellany(node);
                }
                return;
            }

            if (selected)
            {
                Append("<");
                Append(element.Name);
            }

            var usage = exclusiveUsage;
            if (exclusiveUsage is null)
                WriteInclusiveSubsetNamespaces(element, subset, selected, nearestVisible);
            else
                usage = WriteExclusiveSubsetNamespaces(element, subset, selected, nearestVisible, exclusiveUsage);

            var attributes = new List<CanonicalAttribute>();
            foreach (XmlAttribute attribute in element.Attributes)
            {
                if (attribute.NamespaceURI != XmlnsNamespace && subset.Contains(attribute))
                    attributes.Add(new(attribute.Prefix, attribute.LocalName, attribute.NamespaceURI, attribute.Value));
            }

            if (exclusiveUsage is null && selected && element.ParentNode is XmlElement parent && !ReferenceEquals(parent, nearestVisible))
            {
                if (version10)
                {
                    foreach (var attribute in InheritedXmlAttributes10(element))
                        attributes.Add(new(attribute.Prefix, attribute.LocalName, attribute.NamespaceURI, attribute.Value));
                }
                else
                {
                    InheritXmlAttributes(element, attributes, nearestVisible);
                }
            }
            WriteAttributes(attributes);
            if (selected)
                Append(">");

            var child = position.Clone();
            if (child.MoveToFirstChild())
            {
                do
                {
                    WriteSubsetNode(child, subset, selected ? element : nearestVisible, usage);
                } while (child.MoveToNext());
            }

            if (selected)
                WriteEndElement(element);
        }

        private void WriteInclusiveSubsetNamespaces(XmlElement element, NodeSet subset,
            bool selected, XmlElement? nearestVisible)
        {
            var bindings = subset.Namespaces(element);
            var ancestorBindings = subset.Namespaces(nearestVisible);
            if (selected && bindings?.ContainsKey("") != true && ancestorBindings?.ContainsKey("") == true)
                WriteAttribute("xmlns", "");

            if (bindings is not null)
            {
                foreach (var (prefix, value) in bindings)
                {
                    if (prefix != "xml" && ancestorBindings?.GetValueOrDefault(prefix) != value)
                        WriteAttribute(prefix.Length == 0 ? "xmlns" : $"xmlns:{prefix}", value);
                }
            }
        }

        private Dictionary<string, string?> WriteExclusiveSubsetNamespaces(XmlElement element, NodeSet subset,
            bool selected, XmlElement? nearestVisible, Dictionary<string, string?> ancestorUsage)
        {
            var bindings = subset.Namespaces(element);
            var ancestorBindings = subset.Namespaces(nearestVisible);
            var visiblePrefixes = new HashSet<string>(StringComparer.Ordinal);
            if (selected)
            {
                visiblePrefixes.Add(element.Prefix);
                foreach (XmlAttribute attribute in element.Attributes)
                {
                    if (attribute.Prefix.Length != 0 && attribute.NamespaceURI != XmlnsNamespace &&
                        subset.Contains(attribute))
                        visiblePrefixes.Add(attribute.Prefix);
                }
            }

            var inclusive = exclusivePrefixes!;
            bool undeclareDefault = inclusive.Contains("")
                ? ancestorBindings?.ContainsKey("") == true
                : element.Prefix.Length == 0 && ancestorUsage.GetValueOrDefault("") is { Length: > 0 };
            if (selected && undeclareDefault && bindings?.ContainsKey("") != true)
                WriteAttribute("xmlns", "");

            if (bindings is not null)
            {
                foreach (var (prefix, value) in bindings)
                {
                    if (prefix == "xml")
                        continue;
                    bool render = inclusive.Contains(prefix)
                        ? ancestorBindings?.GetValueOrDefault(prefix) != value
                        : visiblePrefixes.Contains(prefix) && ancestorUsage.GetValueOrDefault(prefix) != value;
                    if (render)
                        WriteAttribute(prefix.Length == 0 ? "xmlns" : $"xmlns:{prefix}", value);
                }
            }

            if (!selected)
                return ancestorUsage;

            // Track the nearest output ancestor visibly using each prefix, including uses with no selected binding.
            var usage = new Dictionary<string, string?>(ancestorUsage);
            foreach (string prefix in visiblePrefixes)
                usage[prefix] = bindings?.GetValueOrDefault(prefix);
            return usage;
        }

        internal void WriteElement(XmlElement element, Dictionary<string, string> inherited,
            IDictionary<string, string>? apexBindings = null)
        {
            var declarations = new SortedDictionary<string, string>(CodePointOrder);
            if (apexBindings is not null)
            {
                foreach (var (prefix, value) in apexBindings)
                    declarations.Add(prefix, value);
            }

            var attributes = new List<CanonicalAttribute>();
            foreach (XmlAttribute attribute in element.Attributes)
            {
                if (attribute.NamespaceURI == XmlnsNamespace)
                {
                    string prefix = attribute.Prefix.Length == 0 ? "" : attribute.LocalName;
                    declarations[prefix] = attribute.Value;
                }
                else
                {
                    attributes.Add(new(attribute.Prefix, attribute.LocalName, attribute.NamespaceURI, attribute.Value));
                }
            }

            if (apexBindings is not null)
                InheritXmlAttributes(element, attributes);

            Append("<");
            Append(element.Name);
            var scope = inherited;
            if (declarations.Count != 0)
            {
                scope = new Dictionary<string, string>(inherited);
                foreach (var (prefix, value) in declarations)
                {
                    if ((prefix == "xml") != (value == XmlNamespace))
                        throw new CryptographicException("Invalid binding for the xml prefix.");
                    if (prefix == "xmlns" || value == XmlnsNamespace || (value.Length == 0 && prefix.Length != 0))
                        throw new CryptographicException("Invalid namespace declaration in Canonical XML 1.1 input.");
                    if (scope.GetValueOrDefault(prefix, "") == value)
                        continue;

                    WriteAttribute(prefix.Length == 0 ? "xmlns" : $"xmlns:{prefix}", value);
                    scope[prefix] = value;
                }
            }

            VerifyBinding(element.Prefix, element.NamespaceURI, scope);
            foreach (var attribute in attributes)
                if (attribute.Prefix.Length != 0 || attribute.NamespaceUri.Length != 0)
                    VerifyBinding(attribute.Prefix, attribute.NamespaceUri, scope, isAttribute: true);
            WriteAttributes(attributes);

            Append(">");
            foreach (XmlNode child in element.ChildNodes)
                WriteContent(child, scope);
            WriteEndElement(element);
        }

        private void WriteAttributes(List<CanonicalAttribute> attributes)
        {
            foreach (var attribute in attributes.OrderBy(attribute => attribute.NamespaceUri, CodePointOrder)
                         .ThenBy(attribute => attribute.LocalName, CodePointOrder))
                WriteAttribute(attribute.Name, attribute.Value);
        }

        private void WriteEndElement(XmlElement element)
        {
            Append("</");
            Append(element.Name);
            Append(">");
        }

        private static void VerifyBinding(string prefix, string namespaceUri, Dictionary<string, string> scope,
            bool isAttribute = false)
        {
            if ((isAttribute && prefix.Length == 0) || scope.GetValueOrDefault(prefix, "") != namespaceUri)
                throw new CryptographicException("Canonical XML 1.1 input contains an inconsistent namespace binding.");
        }

        private static void InheritXmlAttributes(XmlElement element, List<CanonicalAttribute> attributes,
            XmlElement? nearestVisible = null)
        {
            bool hasLang = element.HasAttribute("lang", XmlNamespace);
            bool hasSpace = element.HasAttribute("space", XmlNamespace);
            string? baseValue = element.GetAttributeNode("base", XmlNamespace)?.Value;
            bool fixBase = false;
            bool contiguousOmission = true;
            for (var ancestor = element.ParentNode as XmlElement; ancestor is not null;
                 ancestor = ancestor.ParentNode as XmlElement)
            {
                if (ReferenceEquals(ancestor, nearestVisible))
                    contiguousOmission = false;

                if (!hasLang && ancestor.GetAttributeNode("lang", XmlNamespace) is { } lang)
                {
                    attributes.Add(new("xml", "lang", XmlNamespace, lang.Value));
                    hasLang = true;
                }

                if (!hasSpace && ancestor.GetAttributeNode("space", XmlNamespace) is { } space)
                {
                    attributes.Add(new("xml", "space", XmlNamespace, space.Value));
                    hasSpace = true;
                }

                if (contiguousOmission && ancestor.GetAttributeNode("base", XmlNamespace) is { } ancestorBase)
                {
                    fixBase = true;
                    baseValue = baseValue is null ? ancestorBase.Value : CanonicalXmlBase.Join(ancestorBase.Value, baseValue);
                }
            }

            if (fixBase)
            {
                attributes.RemoveAll(attribute => attribute.NamespaceUri == XmlNamespace && attribute.LocalName == "base");
                if (!string.IsNullOrEmpty(baseValue))
                    attributes.Add(new("xml", "base", XmlNamespace, baseValue));
            }
        }

        private void WriteContent(XmlNode node, Dictionary<string, string> scope)
        {
            if (node is XmlElement element)
                WriteElement(element, scope);
            else if (node is XmlCharacterData text && text is not XmlComment)
                WriteEscaped(text.Data, isAttribute: false);
            else
                WriteMiscellany(node);
        }

        private void WriteDocumentMiscellany(XmlNode node, bool afterElement)
        {
            if (afterElement)
                Append("\n");
            WriteMiscellany(node);
            if (!afterElement)
                Append("\n");
        }

        private void WriteMiscellany(XmlNode node)
        {
            switch (node)
            {
                case XmlProcessingInstruction instruction:
                    if (instruction.Data.Contains("?>", StringComparison.Ordinal))
                        throw new CryptographicException("Invalid processing instruction data in Canonical XML 1.1 input.");
                    Append("<?");
                    Append(instruction.Target);
                    if (instruction.Data.Length != 0)
                    {
                        Append(" ");
                        Append(XmlConvert.VerifyXmlChars(instruction.Data).Replace("\r", "&#xD;", StringComparison.Ordinal));
                    }
                    Append("?>");
                    break;
                case XmlComment comment when comments:
                    if (comment.Data.Contains("--", StringComparison.Ordinal) || comment.Data.EndsWith('-'))
                        throw new CryptographicException("Invalid comment in Canonical XML 1.1 input.");
                    Append("<!--");
                    Append(XmlConvert.VerifyXmlChars(comment.Data).Replace("\r", "&#xD;", StringComparison.Ordinal));
                    Append("-->");
                    break;
            }
        }

        private void WriteAttribute(string name, string value)
        {
            Append(" ");
            Append(name);
            Append("=\"");
            WriteEscaped(value, isAttribute: true);
            Append("\"");
        }

        private void WriteEscaped(string value, bool isAttribute)
        {
            XmlConvert.VerifyXmlChars(value);
            int start = 0;
            for (int i = 0; i < value.Length; i++)
            {
                string? escape = value[i] switch
                {
                    '&' => "&amp;",
                    '<' => "&lt;",
                    '\r' => "&#xD;",
                    '>' when !isAttribute => "&gt;",
                    '"' when isAttribute => "&quot;",
                    '\t' when isAttribute => "&#x9;",
                    '\n' when isAttribute => "&#xA;",
                    _ => null
                };
                if (escape is null)
                    continue;

                Append(value.AsSpan(start, i - start));
                Append(escape);
                start = i + 1;
            }

            Append(value.AsSpan(start));
        }

        private void Append(ReadOnlySpan<char> value)
        {
            if (value.Length > MaxOutputCharacters - _output.Length)
                throw new CryptographicException("Canonical XML 1.1 output exceeds the character limit.");
            _output.Append(value);
        }
    }

    private readonly record struct CanonicalAttribute(string Prefix, string LocalName, string NamespaceUri, string Value)
    {
        internal string Name => Prefix.Length == 0 ? LocalName : $"{Prefix}:{LocalName}";
    }
}
