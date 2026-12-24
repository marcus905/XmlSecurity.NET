using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Xml;
using System.Xml.XPath;

namespace XmlSecurity.NET.Transforms;

// An inherited namespace node is identified by its axis owner and prefix.
internal readonly record struct XPathDomNode(XmlNode Node, string? NamespacePrefix)
{
    internal static XPathDomNode From(XPathNavigator navigator)
    {
        string? prefix = null;
        if (navigator.NodeType == XPathNodeType.Namespace)
        {
            prefix = navigator.LocalName;
            navigator = navigator.Clone();
            navigator.MoveToParent();
        }

        if (navigator is not IHasXmlNode position)
            throw new CryptographicException("XML signature transforms require navigators over an XmlDocument.");
        return new(position.GetNode(), prefix);
    }

    public bool Equals(XPathDomNode other) =>
        ReferenceEquals(Node, other.Node) && NamespacePrefix == other.NamespacePrefix;

    public override int GetHashCode() => HashCode.Combine(RuntimeHelpers.GetHashCode(Node), NamespacePrefix);
}
