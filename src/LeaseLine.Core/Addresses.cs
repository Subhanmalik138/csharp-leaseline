using System.Globalization;

namespace LeaseLine.Core;

/// <summary>
/// An IPv4 address held as a host-order 32-bit integer, so pool arithmetic
/// (next address, range checks, subnet masks) is plain integer math instead
/// of byte juggling at every call site.
/// </summary>
public readonly record struct Ipv4(uint Value) : IComparable<Ipv4>
{
    public static Ipv4 Zero => new(0);
    public static Ipv4 Broadcast => new(0xFFFF_FFFF);

    public bool IsZero => Value == 0;

    public static Ipv4 Parse(string text)
    {
        if (!TryParse(text, out var ip))
            throw new FormatException($"'{text}' is not a valid IPv4 address");
        return ip;
    }

    public static bool TryParse(string? text, out Ipv4 ip)
    {
        ip = Zero;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var parts = text.Trim().Split('.');
        if (parts.Length != 4) return false;
        uint value = 0;
        foreach (var part in parts)
        {
            // Reject leading zeros ("010") — other parsers read those as octal,
            // and a DHCP config is the last place to be ambiguous.
            if (part.Length == 0 || part.Length > 3) return false;
            if (part.Length > 1 && part[0] == '0') return false;
            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var octet))
                return false;
            value = (value << 8) | octet;
        }
        ip = new Ipv4(value);
        return true;
    }

    public static Ipv4 FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 4) throw new ArgumentException("need 4 bytes", nameof(bytes));
        return new Ipv4(((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) |
                        ((uint)bytes[2] << 8) | bytes[3]);
    }

    public void WriteTo(Span<byte> destination)
    {
        destination[0] = (byte)(Value >> 24);
        destination[1] = (byte)(Value >> 16);
        destination[2] = (byte)(Value >> 8);
        destination[3] = (byte)Value;
    }

    public byte[] ToBytes()
    {
        var bytes = new byte[4];
        WriteTo(bytes);
        return bytes;
    }

    public Ipv4 Next() => new(Value + 1);
    public Ipv4 Previous() => new(Value - 1);

    /// <summary>Network address of the subnet this address belongs to.</summary>
    public Ipv4 Network(int prefixLength) => new(Value & Mask(prefixLength));

    public Ipv4 SubnetBroadcast(int prefixLength) =>
        new(Network(prefixLength).Value | ~Mask(prefixLength));

    public bool IsInSubnet(Ipv4 network, int prefixLength) =>
        Network(prefixLength) == network.Network(prefixLength);

    public static uint Mask(int prefixLength)
    {
        if (prefixLength is < 0 or > 32)
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "prefix must be 0-32");
        return prefixLength == 0 ? 0u : 0xFFFF_FFFFu << (32 - prefixLength);
    }

    public static Ipv4 Netmask(int prefixLength) => new(Mask(prefixLength));

    /// <summary>Parses "192.168.1.0/24" into network address + prefix length.</summary>
    public static (Ipv4 Network, int PrefixLength) ParseCidr(string cidr)
    {
        var slash = cidr.IndexOf('/');
        if (slash < 0) throw new FormatException($"'{cidr}' is not CIDR notation (expected a.b.c.d/n)");
        var address = Parse(cidr[..slash]);
        if (!int.TryParse(cidr[(slash + 1)..], out var prefix) || prefix is < 0 or > 32)
            throw new FormatException($"'{cidr}' has an invalid prefix length");
        return (address.Network(prefix), prefix);
    }

    public int CompareTo(Ipv4 other) => Value.CompareTo(other.Value);
    public static bool operator <(Ipv4 a, Ipv4 b) => a.Value < b.Value;
    public static bool operator >(Ipv4 a, Ipv4 b) => a.Value > b.Value;
    public static bool operator <=(Ipv4 a, Ipv4 b) => a.Value <= b.Value;
    public static bool operator >=(Ipv4 a, Ipv4 b) => a.Value >= b.Value;

    public override string ToString() =>
        $"{Value >> 24}.{(Value >> 16) & 0xFF}.{(Value >> 8) & 0xFF}.{Value & 0xFF}";
}

/// <summary>
/// A 48-bit Ethernet MAC address. This is the lease identity: two requests
/// with the same chaddr are the same client, whatever IP they ask for.
/// </summary>
public readonly record struct MacAddress(ulong Value)
{
    public static MacAddress Parse(string text)
    {
        if (!TryParse(text, out var mac))
            throw new FormatException($"'{text}' is not a valid MAC address");
        return mac;
    }

    public static bool TryParse(string? text, out MacAddress mac)
    {
        mac = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var cleaned = text.Trim().Replace("-", ":").Replace(".", ":");
        var parts = cleaned.Split(':');
        // Accept Cisco dotted form "aabb.ccdd.eeff" after the replace above:
        // it becomes three 4-hex groups, handled by expanding each group.
        var octets = new List<byte>(6);
        foreach (var part in parts)
        {
            if (part.Length == 4)
            {
                if (!byte.TryParse(part[..2], NumberStyles.HexNumber, null, out var hi)) return false;
                if (!byte.TryParse(part[2..], NumberStyles.HexNumber, null, out var lo)) return false;
                octets.Add(hi);
                octets.Add(lo);
            }
            else if (part.Length is >= 1 and <= 2)
            {
                if (!byte.TryParse(part, NumberStyles.HexNumber, null, out var octet)) return false;
                octets.Add(octet);
            }
            else return false;
        }
        if (octets.Count != 6) return false;
        ulong value = 0;
        foreach (var octet in octets) value = (value << 8) | octet;
        mac = new MacAddress(value);
        return true;
    }

    public static MacAddress FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 6) throw new ArgumentException("need 6 bytes", nameof(bytes));
        ulong value = 0;
        for (var i = 0; i < 6; i++) value = (value << 8) | bytes[i];
        return new MacAddress(value);
    }

    public void WriteTo(Span<byte> destination)
    {
        for (var i = 0; i < 6; i++)
            destination[i] = (byte)(Value >> (40 - 8 * i));
    }

    public byte[] ToBytes()
    {
        var bytes = new byte[6];
        WriteTo(bytes);
        return bytes;
    }

    public bool IsBroadcast => Value == 0xFFFF_FFFF_FFFF;
    public bool IsMulticast => ((Value >> 40) & 1) == 1;

    public override string ToString()
    {
        var value = Value;
        return string.Join(":", Enumerable.Range(0, 6)
            .Select(i => ((value >> (40 - 8 * i)) & 0xFF).ToString("x2")));
    }
}
