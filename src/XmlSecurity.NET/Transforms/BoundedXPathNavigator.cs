using System.Security.Cryptography;
using System.Xml;
using System.Xml.XPath;

namespace XmlSecurity.NET.Transforms;

// XPath evaluation clones its navigator. All positions share the same work budget.
internal sealed class BoundedXPathNavigator : XPathNavigator
{
    private readonly Budget _budget;
    internal XPathNavigator Position { get; }

    internal BoundedXPathNavigator(XPathNavigator position) : this(position, new Budget()) { }

    private BoundedXPathNavigator(XPathNavigator position, Budget budget)
    {
        Position = position.Clone();
        _budget = budget;
    }

    internal BoundedXPathNavigator WithPosition(XPathNavigator position)
    {
        _budget.Spend();
        return new(position, _budget);
    }

    public override XPathNavigator Clone() => WithPosition(Position);
    public override string BaseURI => Position.BaseURI;
    public override bool IsEmptyElement => Position.IsEmptyElement;
    public override string LocalName => Position.LocalName;
    public override string Name => Position.Name;
    public override string NamespaceURI => Position.NamespaceURI;
    public override XmlNameTable NameTable => Position.NameTable;
    public override XPathNodeType NodeType => Position.NodeType;
    public override string Prefix => Position.Prefix;
    public override string XmlLang => Position.XmlLang;

    public override string Value
    {
        get
        {
            _budget.Spend();
            string value = Position.Value;
            _budget.Spend(value.Length);
            return value;
        }
    }

    public override bool IsSamePosition(XPathNavigator other)
    {
        _budget.Spend();
        return other is BoundedXPathNavigator bounded && Position.IsSamePosition(bounded.Position);
    }

    public override XmlNodeOrder ComparePosition(XPathNavigator? other)
    {
        _budget.Spend();
        return other is BoundedXPathNavigator bounded
            ? Position.ComparePosition(bounded.Position)
            : XmlNodeOrder.Unknown;
    }

    public override bool MoveTo(XPathNavigator other)
    {
        _budget.Spend();
        return other is BoundedXPathNavigator bounded && Position.MoveTo(bounded.Position);
    }

    public override bool MoveToFirstAttribute()
    {
        _budget.Spend();
        return Position.MoveToFirstAttribute();
    }

    public override bool MoveToNextAttribute()
    {
        _budget.Spend();
        return Position.MoveToNextAttribute();
    }

    public override bool MoveToFirstChild()
    {
        _budget.Spend();
        return Position.MoveToFirstChild();
    }

    public override bool MoveToFirstNamespace(XPathNamespaceScope namespaceScope)
    {
        _budget.Spend();
        if (!Position.MoveToFirstNamespace(namespaceScope))
            return false;
        if (Position.Value.Length != 0 || MoveToNextNamespace(namespaceScope))
            return true;

        Position.MoveToParent();
        return false;
    }

    public override bool MoveToNextNamespace(XPathNamespaceScope namespaceScope)
    {
        var previous = Position.Clone();
        while (true)
        {
            _budget.Spend();
            if (!Position.MoveToNextNamespace(namespaceScope))
            {
                Position.MoveTo(previous);
                return false;
            }

            if (Position.Value.Length != 0)
                return true;
        }
    }

    public override bool MoveToId(string id)
    {
        _budget.Spend();
        return Position.MoveToId(id);
    }

    public override bool MoveToNext()
    {
        _budget.Spend();
        return Position.MoveToNext();
    }

    public override bool MoveToParent()
    {
        _budget.Spend();
        return Position.MoveToParent();
    }

    public override bool MoveToPrevious()
    {
        _budget.Spend();
        return Position.MoveToPrevious();
    }

    private sealed class Budget
    {
        private int _remaining = 2_000_000;

        internal void Spend(int amount = 1)
        {
            _remaining -= amount;
            if (_remaining < 0)
                throw new CryptographicException("XPath Filter 2.0 exceeded its evaluation work budget.");
        }
    }
}
