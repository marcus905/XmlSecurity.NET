using System.Security.Cryptography;
using System.Xml;
using System.Xml.XPath;
using System.Xml.Xsl;

namespace XmlSecurity.NET.Transforms;

internal static class XPathFilter2
{
    internal const string Algorithm = "http://www.w3.org/2002/06/xmldsig-filter2";
    private const string DsNamespace = "http://www.w3.org/2000/09/xmldsig#";
    private const string XmlnsNamespace = "http://www.w3.org/2000/xmlns/";
    private const int MaxFilters = 16;
    private const int MaxExpressionLength = 512;

    internal static IReadOnlyList<XPathNavigator> CreateDocumentNodeSet(XmlDocument document, bool includeComments) =>
        IndexDocument(document)
            .Where(node => includeComments || node.Navigator.NodeType != XPathNodeType.Comment)
            .Select(node => node.Navigator)
            .ToArray();

    internal static IReadOnlyList<XPathNavigator> Apply(
        XmlDocument document, IReadOnlyList<XPathNavigator> input, XmlElement transform)
    {
        XmlNode parameterRoot = transform;
        for (int depth = 0; parameterRoot.ParentNode is { } parent; depth++)
        {
            if (depth == XmlDomLimits.MaxDepth)
                throw new CryptographicException("XPath Filter 2.0 parameters exceed the DOM depth limit.");
            parameterRoot = parent;
        }

        if (!ReferenceEquals(parameterRoot, document))
            XmlDomLimits.Validate(parameterRoot);
        var filters = ReadFilters(transform);
        var nodes = IndexDocument(document);
        int inputCount = input.Count;
        if (inputCount > XmlDomLimits.MaxNodes)
            throw new CryptographicException("XPath Filter 2.0 input exceeds the node limit.");

        var indexes = new Dictionary<XPathDomNode, int>(nodes.Count);
        for (int i = 0; i < nodes.Count; i++)
            indexes.Add(XPathDomNode.From(nodes[i].Navigator), i);

        var inInput = new bool[nodes.Count];
        for (int i = 0; i < inputCount; i++)
        {
            if (!indexes.TryGetValue(XPathDomNode.From(input[i]), out int index))
                throw new CryptographicException("XPath Filter 2.0 input contains a node outside the original document.");
            inInput[index] = true;
        }

        var included = new bool[nodes.Count];
        Array.Fill(included, true);
        var selected = new bool[nodes.Count];
        var root = new BoundedXPathNavigator(nodes[0].Navigator);
        foreach (var filter in filters)
        {
            Array.Clear(selected);
            var context = new FilterContext(filter.Element, document, root);
            try
            {
                var expression = XPathExpression.Compile(filter.Expression, context);
                if (root.Evaluate(expression) is not XPathNodeIterator results)
                    throw new CryptographicException("XPath Filter 2.0 expressions must return a node-set.");

                while (results.MoveNext())
                {
                    if (results.Current is not BoundedXPathNavigator match ||
                        !indexes.TryGetValue(XPathDomNode.From(match.Position), out int index))
                    {
                        throw new CryptographicException("XPath Filter 2.0 returned a node outside the original document.");
                    }

                    selected[index] = true;
                }
            }
            catch (XPathException exception)
            {
                throw new CryptographicException("Invalid XPath Filter 2.0 expression.", exception);
            }

            for (int i = 0; i < nodes.Count; i++)
            {
                int parent = nodes[i].Parent;
                // Parents precede children, so a selected root propagates to its entire subtree.
                selected[i] |= parent >= 0 && selected[parent];
                included[i] = filter.Operation switch
                {
                    Operation.Intersect => included[i] && selected[i],
                    Operation.Subtract => included[i] && !selected[i],
                    Operation.Union => included[i] || selected[i],
                    _ => throw new InvalidOperationException()
                };
            }
        }

        var output = new List<XPathNavigator>();
        for (int i = 0; i < nodes.Count; i++)
        {
            if (inInput[i] && included[i])
                output.Add(nodes[i].Navigator);
        }

        return output;
    }

    private static List<Filter> ReadFilters(XmlElement transform)
    {
        if (transform.LocalName != "Transform" || transform.NamespaceURI != DsNamespace ||
            transform.GetAttribute("Algorithm") != Algorithm)
        {
            throw new CryptographicException("Expected an XMLDSig XPath Filter 2.0 transform.");
        }

        var filters = new List<Filter>();
        foreach (XmlNode child in transform.ChildNodes)
        {
            if (child.NodeType is XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace
                or XmlNodeType.Comment or XmlNodeType.ProcessingInstruction ||
                (child.NodeType is XmlNodeType.Text or XmlNodeType.CDATA &&
                 child.Value!.All(character => character is ' ' or '\t' or '\n' or '\r')))
            {
                continue;
            }

            if (child is not XmlElement element || element.LocalName != "XPath" ||
                element.NamespaceURI != Algorithm || filters.Count == MaxFilters)
            {
                throw new CryptographicException("Invalid XPath Filter 2.0 parameter list.");
            }

            foreach (XmlAttribute attribute in element.Attributes)
            {
                if (attribute.NamespaceURI != XmlnsNamespace &&
                    (attribute.NamespaceURI.Length != 0 || attribute.LocalName != "Filter"))
                    throw new CryptographicException("Unexpected XPath Filter 2.0 parameter attribute.");
            }

            var operation = element.GetAttribute("Filter") switch
            {
                "intersect" => Operation.Intersect,
                "subtract" => Operation.Subtract,
                "union" => Operation.Union,
                _ => throw new CryptographicException("Invalid XPath Filter 2.0 operation.")
            };

            foreach (XmlNode content in element.ChildNodes)
            {
                if (content.NodeType is XmlNodeType.Element or XmlNodeType.EntityReference)
                    throw new CryptographicException("XPath Filter 2.0 expressions must contain character data.");
            }

            string expression = element.InnerText;
            if (string.IsNullOrWhiteSpace(expression) || expression.Length > MaxExpressionLength)
                throw new CryptographicException("Invalid XPath Filter 2.0 expression length.");

            filters.Add(new(element, expression, operation));
        }

        if (filters.Count == 0)
            throw new CryptographicException("XPath Filter 2.0 requires at least one XPath expression.");
        return filters;
    }

    private static List<IndexedNode> IndexDocument(XmlDocument document)
    {
        if (document.DocumentElement is null)
            throw new CryptographicException("XPath Filter 2.0 requires a document element.");
        XmlDomLimits.Validate(document);
        var nodes = new List<IndexedNode>();
        Visit(document.CreateNavigator()!, -1);
        return nodes;

        void Visit(XPathNavigator position, int parent)
        {
            int current = Add(position, parent);
            var axis = position.Clone();
            if (axis.MoveToFirstNamespace(XPathNamespaceScope.All))
            {
                do
                {
                    // The DOM navigator can expose a default namespace undeclaration.
                    if (axis.Value.Length != 0)
                        Add(axis, current);
                } while (axis.MoveToNextNamespace(XPathNamespaceScope.All));
                axis.MoveTo(position);
            }

            if (axis.MoveToFirstAttribute())
            {
                do
                {
                    Add(axis, current);
                } while (axis.MoveToNextAttribute());
                axis.MoveTo(position);
            }

            if (axis.MoveToFirstChild())
            {
                do
                {
                    Visit(axis, current);
                } while (axis.MoveToNext());
            }
        }

        int Add(XPathNavigator position, int parent)
        {
            if (nodes.Count == XmlDomLimits.MaxNodes)
                throw new CryptographicException("XPath Filter 2.0 document exceeds the XPath node limit.");
            nodes.Add(new(position.Clone(), parent));
            return nodes.Count - 1;
        }
    }

    private readonly record struct IndexedNode(XPathNavigator Navigator, int Parent);
    private readonly record struct Filter(XmlElement Element, string Expression, Operation Operation);
    private enum Operation { Intersect, Subtract, Union }

    private sealed class FilterContext : XsltContext
    {
        private readonly HereFunction _here;

        internal FilterContext(XmlElement element, XmlDocument document, BoundedXPathNavigator root)
        {
            var parameter = element.CreateNavigator()!;
            foreach (var (prefix, ns) in parameter.GetNamespacesInScope(XmlNamespaceScope.All))
            {
                if (prefix.Length != 0)
                    AddNamespace(prefix, ns);
            }

            _here = new HereFunction(element, document, root);
        }

        public override bool Whitespace => true;
        public override bool PreserveWhitespace(XPathNavigator node) => true;
        public override int CompareDocument(string first, string second) => string.CompareOrdinal(first, second);

        public override string LookupNamespace(string prefix) =>
            prefix.Length == 0 ? "" : base.LookupNamespace(prefix)
                ?? throw new XPathException($"Undeclared XPath Filter 2.0 prefix '{prefix}'.");

        public override IXsltContextVariable ResolveVariable(string prefix, string name) =>
            throw new XPathException("Variables are unavailable in XPath Filter 2.0.");

        public override IXsltContextFunction ResolveFunction(string prefix, string name, XPathResultType[] args)
        {
            if (prefix.Length == 0 && name == "here" && args.Length == 0)
                return _here;
            throw new XPathException("Unknown XPath Filter 2.0 function.");
        }
    }

    private sealed class HereFunction(XmlElement element, XmlDocument document, BoundedXPathNavigator root)
        : IXsltContextFunction
    {
        public int Minargs => 0;
        public int Maxargs => 0;
        public XPathResultType ReturnType => XPathResultType.NodeSet;
        public XPathResultType[] ArgTypes => [];

        public object Invoke(XsltContext context, object[] args, XPathNavigator docContext)
        {
            var position = element.CreateNavigator()!;
            var owner = position.Clone();
            owner.MoveToRoot();
            if (!owner.IsSamePosition(document.CreateNavigator()!))
                throw new XPathException("here() requires the expression to be in the input document.");
            return root.WithPosition(position).Select(".");
        }
    }
}
