namespace LeaseLine.Core;

public enum LeaseState
{
    /// <summary>Address held briefly after an OFFER, awaiting REQUEST.</summary>
    Offered,
    /// <summary>ACKed lease the client is using.</summary>
    Active,
    /// <summary>Client DECLINEd the address; quarantined before reuse.</summary>
    Declined,
}

/// <summary>
/// One address binding. Expired and released leases are removed outright
/// rather than kept as tombstones — history belongs in logs, and a stale
/// record that still blocks allocation is the classic DHCP bug.
/// </summary>
public sealed class Lease
{
    public required MacAddress Mac { get; set; }
    public required Ipv4 Ip { get; set; }
    public string? HostName { get; set; }
    public LeaseState State { get; set; }
    public DateTimeOffset GrantedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public uint LastXid { get; set; }

    public bool IsExpired(DateTimeOffset now) => now >= ExpiresAt;

    public TimeSpan Remaining(DateTimeOffset now) =>
        ExpiresAt > now ? ExpiresAt - now : TimeSpan.Zero;

    public Lease Clone() => new()
    {
        Mac = Mac,
        Ip = Ip,
        HostName = HostName,
        State = State,
        GrantedAt = GrantedAt,
        ExpiresAt = ExpiresAt,
        LastXid = LastXid,
    };
}

/// <summary>Counters for the admin API and CLI stats. Monotonic per process.</summary>
public sealed class ServerStats
{
    public long Discovers { get; internal set; }
    public long Offers { get; internal set; }
    public long Requests { get; internal set; }
    public long Acks { get; internal set; }
    public long Naks { get; internal set; }
    public long Releases { get; internal set; }
    public long Declines { get; internal set; }
    public long Informs { get; internal set; }
    public long PoolExhausted { get; internal set; }
    public long Malformed { get; internal set; }
    public long Ignored { get; internal set; }
}
