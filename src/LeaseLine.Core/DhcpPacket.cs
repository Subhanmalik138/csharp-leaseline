using System.Buffers.Binary;
using System.Text;

namespace LeaseLine.Core;

/// <summary>DHCP message types, option 53 (RFC 2132 §9.6).</summary>
public enum DhcpMessageType : byte
{
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

/// <summary>Option codes LeaseLine reads or writes (RFC 2132).</summary>
public static class DhcpOption
{
    public const byte Pad = 0;
    public const byte SubnetMask = 1;
    public const byte Router = 3;
    public const byte DnsServer = 6;
    public const byte HostName = 12;
    public const byte DomainName = 15;
    public const byte BroadcastAddress = 28;
    public const byte RequestedIp = 50;
    public const byte LeaseTime = 51;
    public const byte MessageType = 53;
    public const byte ServerIdentifier = 54;
    public const byte ParameterRequestList = 55;
    public const byte Message = 56;
    public const byte RenewalTime = 58;   // T1
    public const byte RebindingTime = 59; // T2
    public const byte ClientIdentifier = 61;
    public const byte End = 255;
}

/// <summary>
/// One DHCPv4 packet: the fixed 236-byte BOOTP header, the 4-byte magic
/// cookie, then TLV options. Parsing is strict about lengths — a truncated
/// option is a malformed packet, not something to guess around — but tolerant
/// of unknown options, which are preserved verbatim.
/// </summary>
public sealed class DhcpPacket
{
    public const int HeaderLength = 236;
    public const int CookieOffset = 236;
    public const int OptionsOffset = 240;
    private static readonly byte[] MagicCookie = { 99, 130, 83, 99 };

    public byte Op { get; set; } = 1;          // 1 = request, 2 = reply
    public byte HType { get; set; } = 1;       // 1 = Ethernet
    public byte HLen { get; set; } = 6;
    public byte Hops { get; set; }
    public uint Xid { get; set; }
    public ushort Secs { get; set; }
    public ushort Flags { get; set; }
    public Ipv4 CiAddr { get; set; }           // client IP (renew/release)
    public Ipv4 YiAddr { get; set; }           // "your" IP (offer/ack)
    public Ipv4 SiAddr { get; set; }           // next server
    public Ipv4 GiAddr { get; set; }           // relay agent
    public MacAddress ChAddr { get; set; }
    public string SName { get; set; } = "";
    public string File { get; set; } = "";

    /// <summary>Raw options by code. Repeated codes keep the last value.</summary>
    public Dictionary<byte, byte[]> Options { get; } = new();

    public bool BroadcastFlag => (Flags & 0x8000) != 0;

    public DhcpMessageType? MessageType =>
        Options.TryGetValue(DhcpOption.MessageType, out var raw) && raw.Length >= 1
            ? (DhcpMessageType)raw[0]
            : null;

    public Ipv4? RequestedIp => GetIpOption(DhcpOption.RequestedIp);
    public Ipv4? ServerIdentifier => GetIpOption(DhcpOption.ServerIdentifier);

    public string? HostName =>
        Options.TryGetValue(DhcpOption.HostName, out var raw) && raw.Length > 0
            ? Encoding.ASCII.GetString(raw).TrimEnd('\0')
            : null;

    public byte[]? ParameterRequestList =>
        Options.TryGetValue(DhcpOption.ParameterRequestList, out var raw) ? raw : null;

    public Ipv4? GetIpOption(byte code) =>
        Options.TryGetValue(code, out var raw) && raw.Length >= 4
            ? Ipv4.FromBytes(raw)
            : null;

    public uint? GetUInt32Option(byte code) =>
        Options.TryGetValue(code, out var raw) && raw.Length >= 4
            ? BinaryPrimitives.ReadUInt32BigEndian(raw)
            : null;

    public void SetMessageType(DhcpMessageType type) =>
        Options[DhcpOption.MessageType] = new[] { (byte)type };

    public void SetIpOption(byte code, Ipv4 ip) => Options[code] = ip.ToBytes();

    public void SetIpListOption(byte code, IEnumerable<Ipv4> ips)
    {
        var list = ips.ToList();
        var raw = new byte[list.Count * 4];
        for (var i = 0; i < list.Count; i++) list[i].WriteTo(raw.AsSpan(i * 4));
        Options[code] = raw;
    }

    public void SetUInt32Option(byte code, uint value)
    {
        var raw = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(raw, value);
        Options[code] = raw;
    }

    public void SetStringOption(byte code, string value) =>
        Options[code] = Encoding.ASCII.GetBytes(value);

    public static DhcpPacket Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < OptionsOffset)
            throw new FormatException(
                $"packet too short: {data.Length} bytes, need at least {OptionsOffset}");
        if (!data.Slice(CookieOffset, 4).SequenceEqual(MagicCookie))
            throw new FormatException("missing DHCP magic cookie (99.130.83.99)");

        var packet = new DhcpPacket
        {
            Op = data[0],
            HType = data[1],
            HLen = data[2],
            Hops = data[3],
            Xid = BinaryPrimitives.ReadUInt32BigEndian(data[4..]),
            Secs = BinaryPrimitives.ReadUInt16BigEndian(data[8..]),
            Flags = BinaryPrimitives.ReadUInt16BigEndian(data[10..]),
            CiAddr = Ipv4.FromBytes(data[12..]),
            YiAddr = Ipv4.FromBytes(data[16..]),
            SiAddr = Ipv4.FromBytes(data[20..]),
            GiAddr = Ipv4.FromBytes(data[24..]),
            ChAddr = MacAddress.FromBytes(data[28..]),
            SName = ReadFixedString(data.Slice(44, 64)),
            File = ReadFixedString(data.Slice(108, 128)),
        };

        var pos = OptionsOffset;
        while (pos < data.Length)
        {
            var code = data[pos++];
            if (code == DhcpOption.Pad) continue;
            if (code == DhcpOption.End) break;
            if (pos >= data.Length)
                throw new FormatException($"option {code} is missing its length byte");
            var length = data[pos++];
            if (pos + length > data.Length)
                throw new FormatException(
                    $"option {code} claims {length} bytes but only {data.Length - pos} remain");
            packet.Options[code] = data.Slice(pos, length).ToArray();
            pos += length;
        }
        return packet;
    }

    public byte[] Serialize()
    {
        using var stream = new MemoryStream(OptionsOffset + 64);
        var header = new byte[OptionsOffset];
        header[0] = Op;
        header[1] = HType;
        header[2] = HLen;
        header[3] = Hops;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4), Xid);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(8), Secs);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(10), Flags);
        CiAddr.WriteTo(header.AsSpan(12));
        YiAddr.WriteTo(header.AsSpan(16));
        SiAddr.WriteTo(header.AsSpan(20));
        GiAddr.WriteTo(header.AsSpan(24));
        ChAddr.WriteTo(header.AsSpan(28));
        WriteFixedString(header.AsSpan(44, 64), SName);
        WriteFixedString(header.AsSpan(108, 128), File);
        MagicCookie.CopyTo(header, CookieOffset);
        stream.Write(header);

        // Message type first, then the rest in code order: clients do not
        // care, but packet captures read much better this way.
        foreach (var (code, raw) in Options
                     .OrderBy(kv => kv.Key == DhcpOption.MessageType ? 0 : 1)
                     .ThenBy(kv => kv.Key))
        {
            // Long values are split across repeated option instances
            // (RFC 2132 §2); our own options never need it, but a relayed
            // packet might carry one.
            for (var offset = 0; offset < Math.Max(raw.Length, 1); offset += 255)
            {
                var chunk = Math.Min(255, raw.Length - offset);
                stream.WriteByte(code);
                stream.WriteByte((byte)chunk);
                stream.Write(raw, offset, chunk);
                if (raw.Length == 0) break;
            }
        }
        stream.WriteByte(DhcpOption.End);
        // Pad to the 300-byte minimum many clients expect (RFC 2131 §2).
        while (stream.Length < 300) stream.WriteByte(DhcpOption.Pad);
        return stream.ToArray();
    }

    private static string ReadFixedString(ReadOnlySpan<byte> field)
    {
        var end = field.IndexOf((byte)0);
        if (end < 0) end = field.Length;
        return Encoding.ASCII.GetString(field[..end]);
    }

    private static void WriteFixedString(Span<byte> field, string value)
    {
        var bytes = Encoding.ASCII.GetBytes(value);
        bytes.AsSpan(0, Math.Min(bytes.Length, field.Length)).CopyTo(field);
    }
}
