namespace LeaseLine.Core;

/// <summary>
/// The DHCP state machine, transport-free: packets in, reply packets (or
/// null) out. The UDP server, the CLI simulator, and the tests all drive
/// this same engine, so behaviour verified in a test is behaviour on the
/// wire. All public methods take one lock — DHCP traffic is tiny and a
/// single lock keeps allocation decisions atomic (two DISCOVERs must never
/// be offered the same address).
/// </summary>
public sealed class LeaseEngine
{
    private readonly ServerConfig _config;
    private readonly IReadOnlyDictionary<MacAddress, Ipv4> _reservations;
    private readonly IReadOnlySet<Ipv4> _excluded;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _gate = new();

    // Keyed by MAC: a client holds at most one binding. Declined addresses
    // are keyed by IP instead, because the quarantine outlives the client
    // that reported the conflict.
    private readonly Dictionary<MacAddress, Lease> _leases = new();
    private readonly Dictionary<Ipv4, DateTimeOffset> _quarantine = new();

    public ServerStats Stats { get; } = new();
    public ServerConfig Config => _config;

    /// <summary>Raised after any state change, so persistence can snapshot.</summary>
    public event Action? Changed;

    public LeaseEngine(ServerConfig config, Func<DateTimeOffset>? clock = null)
    {
        config.ThrowIfInvalid();
        _config = config;
        _reservations = config.ParsedReservations();
        _excluded = config.ParsedExcluded();
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Handles one client packet; returns the reply, or null for none.</summary>
    public DhcpPacket? Handle(DhcpPacket packet)
    {
        lock (_gate)
        {
            var now = _clock();
            SweepExpired(now);

            if (packet.Op != 1 || packet.MessageType is not { } type)
            {
                Stats.Ignored++;
                return null;
            }

            DhcpPacket? reply = type switch
            {
                DhcpMessageType.Discover => OnDiscover(packet, now),
                DhcpMessageType.Request => OnRequest(packet, now),
                DhcpMessageType.Release => OnRelease(packet),
                DhcpMessageType.Decline => OnDecline(packet, now),
                DhcpMessageType.Inform => OnInform(packet),
                _ => null, // Offer/Ack/Nak are server messages; never answer them
            };
            if (reply is null && type is DhcpMessageType.Offer
                or DhcpMessageType.Ack or DhcpMessageType.Nak)
                Stats.Ignored++;
            return reply;
        }
    }

    private DhcpPacket? OnDiscover(DhcpPacket packet, DateTimeOffset now)
    {
        Stats.Discovers++;
        var ip = Allocate(packet.ChAddr, packet.RequestedIp, now);
        if (ip is not { } offered)
        {
            Stats.PoolExhausted++;
            return null; // silence is the protocol's "no address for you"
        }

        _leases[packet.ChAddr] = new Lease
        {
            Mac = packet.ChAddr,
            Ip = offered,
            HostName = packet.HostName,
            State = LeaseState.Offered,
            GrantedAt = now,
            ExpiresAt = now.AddSeconds(_config.OfferSeconds),
            LastXid = packet.Xid,
        };
        Stats.Offers++;
        Changed?.Invoke();
        return BuildReply(packet, DhcpMessageType.Offer, offered);
    }

    private DhcpPacket? OnRequest(DhcpPacket packet, DateTimeOffset now)
    {
        Stats.Requests++;

        // Selecting state: the client picked one server's offer. If it
        // picked someone else, drop our offer and stay silent (RFC 2131
        // §4.3.2) — answering would fight the chosen server.
        if (packet.ServerIdentifier is { } chosen && chosen != _config.ServerAddress)
        {
            if (_leases.TryGetValue(packet.ChAddr, out var ours) &&
                ours.State == LeaseState.Offered)
            {
                _leases.Remove(packet.ChAddr);
                Changed?.Invoke();
            }
            Stats.Ignored++;
            return null;
        }

        // The address being claimed: option 50 when selecting/rebinding,
        // ciaddr when renewing an existing lease.
        var claimed = packet.RequestedIp ??
                      (!packet.CiAddr.IsZero ? packet.CiAddr : (Ipv4?)null);
        if (claimed is not { } ip)
            return Nak(packet, "no requested address");

        if (!ip.IsInSubnet(_config.Network, _config.PrefixLength))
            return Nak(packet, "requested address is on another subnet");

        // A reservation always wins, and a reserved client may only ever
        // hold its reserved address.
        if (_reservations.TryGetValue(packet.ChAddr, out var reserved) && ip != reserved)
            return Nak(packet, "address does not match reservation");

        var inPool = ip >= _config.PoolStartIp && ip <= _config.PoolEndIp;
        var isReservedForClient = _reservations.TryGetValue(packet.ChAddr, out var r) && r == ip;
        if (!inPool && !isReservedForClient)
            return Nak(packet, "requested address is outside the pool");

        if (_excluded.Contains(ip) && !isReservedForClient)
            return Nak(packet, "requested address is excluded");

        if (IsQuarantined(ip, now))
            return Nak(packet, "address is quarantined after a decline");

        // Someone else holds it (live offer or active lease): NAK so the
        // client restarts instead of colliding.
        var holder = _leases.Values.FirstOrDefault(l => l.Ip == ip && l.Mac != packet.ChAddr);
        if (holder is not null)
            return Nak(packet, "address is leased to another client");

        _leases[packet.ChAddr] = new Lease
        {
            Mac = packet.ChAddr,
            Ip = ip,
            HostName = packet.HostName ??
                       (_leases.TryGetValue(packet.ChAddr, out var prev) ? prev.HostName : null),
            State = LeaseState.Active,
            GrantedAt = now,
            ExpiresAt = now.AddSeconds(_config.LeaseSeconds),
            LastXid = packet.Xid,
        };
        Stats.Acks++;
        Changed?.Invoke();
        return BuildReply(packet, DhcpMessageType.Ack, ip);
    }

    private DhcpPacket? OnRelease(DhcpPacket packet)
    {
        Stats.Releases++;
        // Only the holder may release, and only the address it holds.
        if (_leases.TryGetValue(packet.ChAddr, out var lease) &&
            (packet.CiAddr.IsZero || packet.CiAddr == lease.Ip))
        {
            _leases.Remove(packet.ChAddr);
            Changed?.Invoke();
        }
        return null; // RELEASE is never answered
    }

    private DhcpPacket? OnDecline(DhcpPacket packet, DateTimeOffset now)
    {
        Stats.Declines++;
        var ip = packet.RequestedIp ??
                 (!packet.CiAddr.IsZero ? packet.CiAddr : (Ipv4?)null);
        if (ip is { } declined)
        {
            _quarantine[declined] = now.AddSeconds(_config.DeclineQuarantineSeconds);
            if (_leases.TryGetValue(packet.ChAddr, out var lease) && lease.Ip == declined)
                _leases.Remove(packet.ChAddr);
            Changed?.Invoke();
        }
        return null; // DECLINE is never answered
    }

    private DhcpPacket? OnInform(DhcpPacket packet)
    {
        Stats.Informs++;
        // INFORM: client already has an address, wants configuration only.
        // ACK with options but no lease and no yiaddr (RFC 2131 §4.3.5).
        var reply = BuildReply(packet, DhcpMessageType.Ack, Ipv4.Zero, includeLeaseOptions: false);
        reply.CiAddr = packet.CiAddr;
        Stats.Acks++;
        return reply;
    }

    private DhcpPacket Nak(DhcpPacket packet, string reason)
    {
        Stats.Naks++;
        var reply = BuildReply(packet, DhcpMessageType.Nak, Ipv4.Zero, includeLeaseOptions: false);
        reply.SetStringOption(DhcpOption.Message, reason);
        return reply;
    }

    /// <summary>
    /// Picks an address for a DISCOVER, in preference order: the client's
    /// reservation, its existing binding, the address it asked for (the
    /// "remembered IP" fast path), then the lowest free pool address.
    /// Lowest-first keeps allocation deterministic and easy to reason
    /// about in tests and packet captures.
    /// </summary>
    private Ipv4? Allocate(MacAddress mac, Ipv4? requested, DateTimeOffset now)
    {
        if (_reservations.TryGetValue(mac, out var reserved))
            return IsFreeFor(reserved, mac, now, ignorePoolBounds: true) ? reserved : null;

        if (_leases.TryGetValue(mac, out var existing) &&
            IsFreeFor(existing.Ip, mac, now))
            return existing.Ip;

        if (requested is { } wanted && IsFreeFor(wanted, mac, now))
            return wanted;

        for (var ip = _config.PoolStartIp; ip <= _config.PoolEndIp; ip = ip.Next())
            if (IsFreeFor(ip, mac, now))
                return ip;
        return null;
    }

    private bool IsFreeFor(Ipv4 ip, MacAddress mac, DateTimeOffset now,
        bool ignorePoolBounds = false)
    {
        if (!ignorePoolBounds && (ip < _config.PoolStartIp || ip > _config.PoolEndIp))
            return false;
        if (_excluded.Contains(ip)) return false;
        if (IsQuarantined(ip, now)) return false;
        // A reserved address belongs to its owner even while unused.
        foreach (var (owner, reservedIp) in _reservations)
            if (reservedIp == ip && owner != mac) return false;
        return !_leases.Values.Any(l => l.Ip == ip && l.Mac != mac);
    }

    private bool IsQuarantined(Ipv4 ip, DateTimeOffset now) =>
        _quarantine.TryGetValue(ip, out var until) && now < until;

    private DhcpPacket BuildReply(DhcpPacket request, DhcpMessageType type,
        Ipv4 yiAddr, bool includeLeaseOptions = true)
    {
        var reply = new DhcpPacket
        {
            Op = 2,
            HType = request.HType,
            HLen = request.HLen,
            Hops = request.Hops,
            Xid = request.Xid,
            Flags = request.Flags,
            YiAddr = yiAddr,
            SiAddr = _config.ServerAddress,
            GiAddr = request.GiAddr,
            ChAddr = request.ChAddr,
        };
        reply.SetMessageType(type);
        reply.SetIpOption(DhcpOption.ServerIdentifier, _config.ServerAddress);

        if (type != DhcpMessageType.Nak)
        {
            reply.SetIpOption(DhcpOption.SubnetMask, Ipv4.Netmask(_config.PrefixLength));
            reply.SetIpOption(DhcpOption.BroadcastAddress,
                _config.Network.SubnetBroadcast(_config.PrefixLength));
            if (Ipv4.TryParse(_config.Router, out var router))
                reply.SetIpOption(DhcpOption.Router, router);
            var dns = _config.DnsServers
                .Select(s => Ipv4.TryParse(s, out var ip) ? ip : (Ipv4?)null)
                .Where(ip => ip is not null).Select(ip => ip!.Value).ToList();
            if (dns.Count > 0) reply.SetIpListOption(DhcpOption.DnsServer, dns);
            if (!string.IsNullOrWhiteSpace(_config.DomainName))
                reply.SetStringOption(DhcpOption.DomainName, _config.DomainName);
        }

        if (includeLeaseOptions && type != DhcpMessageType.Nak)
        {
            reply.SetUInt32Option(DhcpOption.LeaseTime, (uint)_config.LeaseSeconds);
            // T1/T2: renew at half the lease, rebind at 87.5% (RFC 2131 §4.4.5).
            reply.SetUInt32Option(DhcpOption.RenewalTime, (uint)(_config.LeaseSeconds / 2));
            reply.SetUInt32Option(DhcpOption.RebindingTime,
                (uint)(_config.LeaseSeconds * 7 / 8));
        }
        return reply;
    }

    // ---- inspection / administration -------------------------------------

    public IReadOnlyList<Lease> Leases
    {
        get
        {
            lock (_gate)
            {
                SweepExpired(_clock());
                return _leases.Values
                    .OrderBy(l => l.Ip)
                    .Select(l => l.Clone())
                    .ToList();
            }
        }
    }

    public IReadOnlyDictionary<Ipv4, DateTimeOffset> Quarantined
    {
        get
        {
            lock (_gate)
            {
                var now = _clock();
                return _quarantine.Where(kv => now < kv.Value)
                    .ToDictionary(kv => kv.Key, kv => kv.Value);
            }
        }
    }

    public (int PoolSize, int Leased, int Offered, int Free) PoolUsage
    {
        get
        {
            lock (_gate)
            {
                SweepExpired(_clock());
                var leased = _leases.Values.Count(l => l.State == LeaseState.Active);
                var offered = _leases.Values.Count(l => l.State == LeaseState.Offered);
                var poolSize = (int)_config.PoolSize;
                return (poolSize, leased, offered,
                    Math.Max(0, poolSize - leased - offered - _excluded.Count));
            }
        }
    }

    /// <summary>Admin release (HTTP API / CLI). False if no such lease.</summary>
    public bool ForceRelease(MacAddress mac)
    {
        lock (_gate)
        {
            if (!_leases.Remove(mac)) return false;
            Changed?.Invoke();
            return true;
        }
    }

    /// <summary>Restores persisted leases, dropping anything already expired.</summary>
    public void Restore(IEnumerable<Lease> leases,
        IEnumerable<KeyValuePair<Ipv4, DateTimeOffset>>? quarantine = null)
    {
        lock (_gate)
        {
            var now = _clock();
            foreach (var lease in leases)
                if (!lease.IsExpired(now) && lease.State == LeaseState.Active)
                    _leases[lease.Mac] = lease.Clone();
            if (quarantine is not null)
                foreach (var (ip, until) in quarantine)
                    if (now < until) _quarantine[ip] = until;
        }
    }

    private void SweepExpired(DateTimeOffset now)
    {
        var expired = _leases.Where(kv => kv.Value.IsExpired(now))
            .Select(kv => kv.Key).ToList();
        foreach (var mac in expired) _leases.Remove(mac);

        var lifted = _quarantine.Where(kv => now >= kv.Value)
            .Select(kv => kv.Key).ToList();
        foreach (var ip in lifted) _quarantine.Remove(ip);
    }
}
