using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace XmlSecurity.NET.Transforms;

internal static class CanonicalXmlBase
{
    private static readonly Regex UriReference = new(
        @"\A(?:(?<scheme>[A-Za-z][A-Za-z0-9+.-]*):)?(?://(?<authority>[^/?#]*))?(?<path>[^?#]*)(?:\?(?<query>[^#]*))?(?:\#[^#]*)?\z",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    internal static void VerifyAbsoluteNamespaceUri(string value)
    {
        if (Parse(value).Scheme is null)
            throw new CryptographicException("Canonical XML 1.1 requires absolute namespace URIs.");
    }

    // RFC 3986 section 5.2.2, with the C14N 1.1 rules for relative paths and fragments.
    internal static string Join(string outer, string inner)
    {
        var basis = Parse(outer);
        var reference = Parse(inner);
        if (reference.Scheme is not null)
            return (reference with { Path = RemoveDotSegments(reference.Path, preserveRelativeReference: false) }).ToString();

        if (reference.Authority is not null)
        {
            return (reference with
            {
                Scheme = basis.Scheme,
                Path = RemoveDotSegments(reference.Path, preserveRelativeReference: false)
            }).ToString();
        }

        string basePath = basis.Path;
        if (basePath == ".." || basePath.EndsWith("/..", StringComparison.Ordinal))
            basePath += "/";

        if (reference.Path.Length == 0)
            return (basis with { Path = basePath, Query = reference.Query ?? basis.Query }).ToString();

        string path = reference.Path;
        if (!path.StartsWith('/'))
        {
            path = basis.Authority is not null && basePath.Length == 0
                ? "/" + path
                : basePath[..(basePath.LastIndexOf('/') + 1)] + path;
        }

        return (basis with
        {
            Path = RemoveDotSegments(path, preserveRelativeReference: basis.Scheme is null && basis.Authority is null),
            Query = reference.Query
        }).ToString();
    }

    private static Parts Parse(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char character = value[i];
            if (char.IsWhiteSpace(character) || char.IsControl(character) ||
                character is '<' or '>' or '"' or '{' or '}' or '|' or '\\' or '^' or '`' ||
                (character == '%' && (i + 2 >= value.Length ||
                    !Uri.IsHexDigit(value[i + 1]) || !Uri.IsHexDigit(value[i + 2]))))
            {
                throw new CryptographicException("Invalid URI reference in xml:base fixup.");
            }
        }

        var match = UriReference.Match(value);
        if (!match.Success)
            throw new CryptographicException("Invalid URI reference in xml:base fixup.");

        string? scheme = Part("scheme");
        string? authority = Part("authority");
        string path = match.Groups["path"].Value;
        if (scheme is null && authority is null && path.Split('/', 2)[0].Contains(':'))
            throw new CryptographicException("Invalid first path segment in xml:base fixup.");
        return new(scheme, authority, path, Part("query"));

        string? Part(string name) => match.Groups[name].Success ? match.Groups[name].Value : null;
    }

    private static string RemoveDotSegments(string path, bool preserveRelativeReference)
    {
        bool absolute = path.StartsWith('/');
        var segments = new List<string>();
        foreach (string segment in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == ".")
                continue;
            if (segment != "..")
            {
                segments.Add(segment);
            }
            else if (segments.Count != 0 && segments[^1] != "..")
            {
                segments.RemoveAt(segments.Count - 1);
            }
            else if (!absolute)
            {
                segments.Add(segment);
            }
        }

        string prefix = absolute ? "/" : "";
        if (preserveRelativeReference && !absolute && segments.Count != 0 && segments[0].Contains(':'))
            prefix = "./";
        string result = prefix + string.Join('/', segments);
        bool directory = path.EndsWith('/') || path.EndsWith("/.", StringComparison.Ordinal) ||
            path.EndsWith("/..", StringComparison.Ordinal) || path == "..";
        if (directory && segments.Count != 0)
            result += "/";
        return result;
    }

    private readonly record struct Parts(string? Scheme, string? Authority, string Path, string? Query)
    {
        public override string ToString() =>
            (Scheme is null ? "" : Scheme + ":") + (Authority is null ? "" : "//" + Authority) +
            Path + (Query is null ? "" : "?" + Query);
    }
}
