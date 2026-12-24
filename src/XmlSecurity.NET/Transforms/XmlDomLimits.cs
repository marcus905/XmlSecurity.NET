using System.Security.Cryptography;
using System.Xml;

namespace XmlSecurity.NET.Transforms;

internal static class XmlDomLimits
{
    internal const int MaxNodes = 32_768;
    internal const int MaxDepth = 128;
    internal const int MaxCharacters = 1_000_000;

    internal static void Validate(XmlNode root, Action<XmlNode>? inspect = null)
    {
        int count = 0;
        long characters = 0;
        Visit(root, 0);

        void Visit(XmlNode node, int depth)
        {
            if (node.NodeType is XmlNodeType.DocumentType or XmlNodeType.EntityReference)
                throw new CryptographicException("XML signature transforms do not accept DTDs or entity references.");
            if (++count > MaxNodes || depth > MaxDepth)
                throw new CryptographicException("XML signature transform input exceeds the DOM size or depth limit.");
            characters += (long)node.Name.Length + (node.Value?.Length ?? 0);
            if (characters > MaxCharacters)
                throw new CryptographicException("XML signature transform input exceeds the character limit.");
            inspect?.Invoke(node);

            if (node.Attributes is { } attributes)
            {
                foreach (XmlAttribute attribute in attributes)
                    Visit(attribute, depth + 1);
            }

            for (XmlNode? child = node.FirstChild; child is not null; child = child.NextSibling)
                Visit(child, depth + 1);
        }
    }
}
