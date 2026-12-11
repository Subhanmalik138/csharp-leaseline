using System.Text.Json;
using System.Text.Json.Serialization;

namespace LeaseLine.Core;

/// <summary>
/// Everything the server needs to hand out addresses on one subnet.
/// Loaded from JSON (see examples/leaseline.json) or built in code by tests.
/// Validation is separate from construction so the CLI can report every
/// problem at once instead of failing on the first one.
/// </summary>
public sealed class ServerConfig
{
    /// <summary>Subnet in CIDR form, e.g. "192.168.1.0/24".</summary>
    public string Subnet { get; set; } = "192.168.1.0/24";

    /// <summary>First address of the dynamic pool (inclusive).</summary>
    public string PoolStart { get; set; } = "192.168.1.100";

    /// <summary>Last address of the dynamic pool (inclusive).</summary>
    public string PoolEnd { get; set; } = "192.168.1.199";

    /// <summary>This server's own address; sent as option 54 and siaddr.</summary>
    public string ServerIp { get; set; } = "192.168.1.1";

    public string? Router { get; set; } = "192.168.1.1";
    public List<string> DnsServers { get; set; } = new() { "1.1.1.1", "8.8.8.8" };
    public string? DomainName { get; set; } = "home.lan";

    /// <summary>Lease lifetime in seconds (option 51). Default: 24 hours.</summary>
    public int LeaseSeconds { get; set; } = 86_400;

    /// <summary>
    /// How long an OFFER holds its address while waiting for the client's
    /// REQUEST. Short on purpose: a client that never answers must not
    /// squat on a pool address.
    /// </summary>
    public int OfferSeconds { get; set; } = 60;

    /// <summary>
    /// How long a DECLINEd address stays quarantined. The client declined
    /// because something already uses the address, so handing it to the
    /// next client would just repeat the conflict.
    /// </summary>
    public int DeclineQuarantineSeconds { get; set; } = 3_600;

    /// <summary>Fixed MAC → IP assignments. Reserved IPs may sit outside the pool.</summary>
    public Dictionary<string, string> Reservations { get; set; } = new();

    /// <summary>Pool addresses never handed out (printers, static hosts…).</summary>
    public List<string> Excluded { get; set; } = new();

    [JsonIgnore] public Ipv4 Network => Ipv4.ParseCidr(Subnet).Network;
    [JsonIgnore] public int PrefixLength => Ipv4.ParseCidr(Subnet).PrefixLength;
    [JsonIgnore] public Ipv4 PoolStartIp => Ipv4.Parse(PoolStart);
    [JsonIgnore] public Ipv4 PoolEndIp => Ipv4.Parse(PoolEnd);
    [JsonIgnore] public Ipv4 ServerAddress => Ipv4.Parse(ServerIp);

    [JsonIgnore]
    public long PoolSize => (long)PoolEndIp.Value - PoolStartIp.Value + 1;

    public IReadOnlyDictionary<MacAddress, Ipv4> ParsedReservations() =>
        Reservations.ToDictionary(
            kv => MacAddress.Parse(kv.Key),
            kv => Ipv4.Parse(kv.Value));

    public IReadOnlySet<Ipv4> ParsedExcluded() =>
        Excluded.Select(Ipv4.Parse).ToHashSet();

    /// <summary>Returns every configuration problem found; empty means usable.</summary>
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();

        Ipv4 network;
        int prefix;
        try { (network, prefix) = Ipv4.ParseCidr(Subnet); }
        catch (FormatException ex) { return new[] { $"subnet: {ex.Message}" }; }

        if (prefix > 30)
            errors.Add($"subnet: /{prefix} leaves no usable host addresses (use /30 or larger)");

        Ipv4? CheckIp(string? text, string field, bool mustBeInSubnet = true)
        {
            if (text is null) return null;
            if (!Ipv4.TryParse(text, out var ip))
            {
                errors.Add($"{field}: '{text}' is not a valid IPv4 address");
                return null;
            }
            if (mustBeInSubnet && !ip.IsInSubnet(network, prefix))
                errors.Add($"{field}: {ip} is outside subnet {Subnet}");
            return ip;
        }

        var poolStart = CheckIp(PoolStart, "poolStart");
        var poolEnd = CheckIp(PoolEnd, "poolEnd");
        var server = CheckIp(ServerIp, "serverIp");
        CheckIp(Router, "router");
        foreach (var dns in DnsServers)
            if (!Ipv4.TryParse(dns, out _))
                errors.Add($"dnsServers: '{dns}' is not a valid IPv4 address");

        if (poolStart is { } start && poolEnd is { } end)
        {
            if (start > end)
                errors.Add($"pool: start {start} is after end {end}");
            var broadcast = network.SubnetBroadcast(prefix);
            if (start == network || end == network)
                errors.Add($"pool: {network} is the network address and cannot be leased");
            if (start == broadcast || end == broadcast)
                errors.Add($"pool: {broadcast} is the broadcast address and cannot be leased");
            if (server is { } srv && srv >= start && srv <= end)
                errors.Add($"serverIp: {srv} sits inside the pool — the server would lease its own address");
        }

        if (LeaseSeconds <= 0) errors.Add("leaseSeconds: must be positive");
        if (OfferSeconds <= 0) errors.Add("offerSeconds: must be positive");
        if (OfferSeconds >= LeaseSeconds)
            errors.Add("offerSeconds: must be shorter than leaseSeconds");
        if (DeclineQuarantineSeconds < 0)
            errors.Add("declineQuarantineSeconds: must not be negative");

        var reservedIps = new HashSet<Ipv4>();
        foreach (var (macText, ipText) in Reservations)
        {
            if (!MacAddress.TryParse(macText, out _))
                errors.Add($"reservations: '{macText}' is not a valid MAC address");
            var ip = CheckIp(ipText, $"reservations[{macText}]");
            if (ip is { } reserved && !reservedIps.Add(reserved))
                errors.Add($"reservations: {reserved} is reserved for more than one MAC");
            if (ip is { } r && server is { } s && r == s)
                errors.Add($"reservations: {r} is the server's own address");
        }

        foreach (var excluded in Excluded)
            CheckIp(excluded, "excluded");

        return errors;
    }

    public void ThrowIfInvalid()
    {
        var errors = Validate();
        if (errors.Count > 0)
            throw new InvalidOperationException(
                "invalid LeaseLine configuration:\n  - " + string.Join("\n  - ", errors));
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    public static ServerConfig FromJson(string json) =>
        JsonSerializer.Deserialize<ServerConfig>(json, JsonOptions)
        ?? throw new FormatException("configuration JSON was empty");

    public static ServerConfig LoadFromFile(string path) =>
        FromJson(File.ReadAllText(path));

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);
}
