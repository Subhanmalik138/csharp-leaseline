using System.Text.Json;

namespace LeaseLine.Core;

/// <summary>
/// Persists active leases and the decline quarantine to one JSON file.
/// Writes go to a temp file in the same directory and are renamed over
/// the target, so a crash mid-write leaves the previous snapshot intact
/// instead of a torn file the server cannot start from. Offers are not
/// persisted: they expire in a minute and clients re-DISCOVER anyway.
/// </summary>
public sealed class LeaseStore
{
    private readonly string _path;
    private readonly object _gate = new();

    public LeaseStore(string path) => _path = path;

    public string Path => _path;

    private sealed class Snapshot
    {
        public List<LeaseDto> Leases { get; set; } = new();
        public Dictionary<string, DateTimeOffset> Quarantine { get; set; } = new();
    }

    private sealed class LeaseDto
    {
        public string Mac { get; set; } = "";
        public string Ip { get; set; } = "";
        public string? HostName { get; set; }
        public DateTimeOffset GrantedAt { get; set; }
        public DateTimeOffset ExpiresAt { get; set; }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };

    public void Save(LeaseEngine engine)
    {
        lock (_gate)
        {
            var snapshot = new Snapshot
            {
                Leases = engine.Leases
                    .Where(l => l.State == LeaseState.Active)
                    .Select(l => new LeaseDto
                    {
                        Mac = l.Mac.ToString(),
                        Ip = l.Ip.ToString(),
                        HostName = l.HostName,
                        GrantedAt = l.GrantedAt,
                        ExpiresAt = l.ExpiresAt,
                    }).ToList(),
                Quarantine = engine.Quarantined
                    .ToDictionary(kv => kv.Key.ToString(), kv => kv.Value),
            };

            var directory = System.IO.Path.GetDirectoryName(
                System.IO.Path.GetFullPath(_path));
            Directory.CreateDirectory(directory!);
            var temp = _path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(snapshot, JsonOptions));
            File.Move(temp, _path, overwrite: true);
        }
    }

    /// <summary>
    /// Loads a snapshot into the engine. A missing file is a fresh start;
    /// a corrupt file is also a fresh start (with the bad file moved aside)
    /// because refusing to serve addresses over a broken cache helps nobody.
    /// </summary>
    public bool LoadInto(LeaseEngine engine)
    {
        lock (_gate)
        {
            if (!File.Exists(_path)) return false;
            try
            {
                var snapshot = JsonSerializer.Deserialize<Snapshot>(
                    File.ReadAllText(_path), JsonOptions)
                    ?? throw new FormatException("empty snapshot");
                var leases = snapshot.Leases.Select(dto => new Lease
                {
                    Mac = MacAddress.Parse(dto.Mac),
                    Ip = Ipv4.Parse(dto.Ip),
                    HostName = dto.HostName,
                    State = LeaseState.Active,
                    GrantedAt = dto.GrantedAt,
                    ExpiresAt = dto.ExpiresAt,
                });
                var quarantine = snapshot.Quarantine.Select(kv =>
                    new KeyValuePair<Ipv4, DateTimeOffset>(
                        Ipv4.Parse(kv.Key), kv.Value));
                engine.Restore(leases, quarantine);
                return true;
            }
            catch (Exception ex) when (ex is JsonException or FormatException)
            {
                var aside = _path + ".corrupt-" +
                            DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
                File.Move(_path, aside, overwrite: true);
                return false;
            }
        }
    }
}
