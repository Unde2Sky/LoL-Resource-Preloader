using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

internal sealed class VerifiedBuildRecord
{
    internal string Version;
    internal string Sha256;
    internal string ModuleName;
    internal long StartRva;
    internal string Source;
    internal string VerifiedUtc;
    internal bool IsBuiltInSeed;

    internal VerifiedBuildRecord Clone()
    {
        return new VerifiedBuildRecord
        {
            Version = Version,
            Sha256 = Sha256,
            ModuleName = ModuleName,
            StartRva = StartRva,
            Source = Source,
            VerifiedUtc = VerifiedUtc,
            IsBuiltInSeed = IsBuiltInSeed
        };
    }
}

internal sealed class VerifiedBuildStore
{
    private const int MaxStoredRecords = 32;
    private const string VerifiedNovember13Sha256 = "0A3DB62E27BB20E88B9FA1111EDC5BD9F80F6D1969B70D7FA3739B9CE3C0691D";
    private const string VerifiedNovember30Sha256 = "D98CCE8AD7863925C3B85D19A2F7C573506B08A738B5547A37697838E6060A5E";

    private static readonly VerifiedBuildRecord[] BuiltInSeeds = new[]
    {
        new VerifiedBuildRecord
        {
            Version = "16.22.836.1077",
            Sha256 = VerifiedNovember13Sha256,
            ModuleName = "League of Legends.exe",
            StartRva = 0x1f518f8,
            Source = "wpr",
            VerifiedUtc = "2026-11-13T00:00:00Z",
            IsBuiltInSeed = true
        },
        new VerifiedBuildRecord
        {
            Version = "16.23.840.6595",
            Sha256 = VerifiedNovember30Sha256,
            ModuleName = "League of Legends.exe",
            StartRva = 0x1f67933,
            Source = "wpr",
            VerifiedUtc = "2026-11-30T00:00:00Z",
            IsBuiltInSeed = true
        }
    };

    private static readonly object HashLock = new object();
    private static readonly object FileLock = new object();
    private static string cachedHashKey = "";
    private static string cachedHashValue = "";

#if TEST
    internal static VerifiedBuildRecord ExtraBuiltInSeedForTest = null;
#endif

    private readonly string path;

    internal VerifiedBuildStore(string path)
    {
        this.path = path;
    }

    internal static string DefaultPath()
    {
#if TEST
        return Path.Combine(Environment.CurrentDirectory, @"work\affinity-preferences-test\verified-builds.ini");
#else
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"LoLResourcePreloader\verified-builds.ini");
#endif
    }

    internal static bool TryGetCachedSha256(string filePath, out string sha256)
    {
        sha256 = null;
        if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return false;
        var info = new FileInfo(filePath);
        string key = BuildHashKey(filePath, info);
        lock (HashLock)
        {
            if (key == cachedHashKey && !string.IsNullOrEmpty(cachedHashValue))
            {
                sha256 = cachedHashValue;
                return true;
            }
        }
        return false;
    }

    internal static string ComputeFileSha256Cached(string filePath)
    {
        var info = new FileInfo(filePath);
        string key = BuildHashKey(filePath, info);
        lock (HashLock)
        {
            if (key == cachedHashKey && !string.IsNullOrEmpty(cachedHashValue))
                return cachedHashValue;
        }
        string hash;
        using (var file = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var sha = SHA256.Create())
        {
            hash = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "").ToUpperInvariant();
        }
        lock (HashLock)
        {
            cachedHashKey = key;
            cachedHashValue = hash;
        }
        return hash;
    }

    private static string BuildHashKey(string filePath, FileInfo info)
    {
        return Path.GetFullPath(filePath) + ":" + info.Length.ToString(CultureInfo.InvariantCulture) + ":" + info.LastWriteTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture);
    }

    internal List<VerifiedBuildRecord> Load()
    {
        lock (FileLock)
        {
            return LoadUnlocked();
        }
    }

    internal VerifiedBuildRecord TryGet(string sha256, string version, bool ignoreBuiltInSeeds)
    {
        if (string.IsNullOrEmpty(sha256)) return null;
        lock (FileLock)
        {
            List<VerifiedBuildRecord> stored = LoadUnlocked();
            for (int i = 0; i < stored.Count; i++)
            {
                VerifiedBuildRecord r = stored[i];
                if (string.Equals(r.Sha256, sha256, StringComparison.OrdinalIgnoreCase))
                    return r.Clone();
            }
        }
        if (ignoreBuiltInSeeds) return null;
#if TEST
        if (ExtraBuiltInSeedForTest != null &&
            string.Equals(ExtraBuiltInSeedForTest.Sha256, sha256, StringComparison.OrdinalIgnoreCase) &&
            (string.IsNullOrEmpty(version) || string.Equals(ExtraBuiltInSeedForTest.Version, version, StringComparison.Ordinal)))
        {
            VerifiedBuildRecord extra = ExtraBuiltInSeedForTest.Clone();
            extra.IsBuiltInSeed = true;
            return extra;
        }
#endif
        for (int i = 0; i < BuiltInSeeds.Length; i++)
        {
            VerifiedBuildRecord seed = BuiltInSeeds[i];
            if (!string.Equals(seed.Sha256, sha256, StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.IsNullOrEmpty(version) && !string.Equals(seed.Version, version, StringComparison.Ordinal)) continue;
            return seed.Clone();
        }
        return null;
    }

    internal void Save(VerifiedBuildRecord record)
    {
        if (record == null || string.IsNullOrEmpty(record.Sha256) || string.IsNullOrEmpty(record.ModuleName) || record.StartRva <= 0)
            throw new ArgumentException("Invalid verified build record.");

        lock (FileLock)
        {
            List<VerifiedBuildRecord> list = LoadUnlocked();
            var filtered = new List<VerifiedBuildRecord>();
            VerifiedBuildRecord clean = new VerifiedBuildRecord
            {
                Version = Sanitize(record.Version),
                Sha256 = Sanitize(record.Sha256).ToUpperInvariant(),
                ModuleName = Sanitize(record.ModuleName),
                StartRva = record.StartRva,
                Source = NormalizeSource(record.Source),
                VerifiedUtc = string.IsNullOrEmpty(record.VerifiedUtc)
                    ? DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
                    : Sanitize(record.VerifiedUtc),
                IsBuiltInSeed = false
            };
            filtered.Add(clean);
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i].Sha256, clean.Sha256, StringComparison.OrdinalIgnoreCase)) continue;
                filtered.Add(list[i]);
                if (filtered.Count >= MaxStoredRecords) break;
            }
            WriteAllUnlocked(filtered);
        }
    }

    internal void RemoveBySha256(string sha256)
    {
        if (string.IsNullOrEmpty(sha256)) return;
        lock (FileLock)
        {
            if (!File.Exists(path)) return;
            List<VerifiedBuildRecord> list = LoadUnlocked();
            var filtered = new List<VerifiedBuildRecord>();
            bool changed = false;
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i].Sha256, sha256, StringComparison.OrdinalIgnoreCase))
                {
                    changed = true;
                    continue;
                }
                filtered.Add(list[i]);
            }
            if (changed) WriteAllUnlocked(filtered);
        }
    }

    private List<VerifiedBuildRecord> LoadUnlocked()
    {
        var records = new List<VerifiedBuildRecord>();
        if (!File.Exists(path)) return records;
        string[] lines;
        try { lines = File.ReadAllLines(path, Encoding.UTF8); }
        catch (IOException) { return records; }
        catch (UnauthorizedAccessException) { return records; }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
            string[] parts = line.Split('|');
            if (parts.Length < 6) continue;
            string version = parts[0].Trim();
            string sha = parts[1].Trim().ToUpperInvariant();
            string moduleName = parts[2].Trim();
            string rvaText = parts[3].Trim();
            string source = NormalizeSource(parts[4].Trim());
            string verifiedUtc = parts[5].Trim();
            if (sha.Length != 64 || moduleName.Length == 0) continue;
            long rva;
            if (rvaText.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                if (!long.TryParse(rvaText.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out rva)) continue;
            }
            else if (!long.TryParse(rvaText, NumberStyles.Integer, CultureInfo.InvariantCulture, out rva))
            {
                continue;
            }
            if (rva <= 0) continue;
            if (!seen.Add(sha)) continue;
            records.Add(new VerifiedBuildRecord
            {
                Version = version,
                Sha256 = sha,
                ModuleName = moduleName,
                StartRva = rva,
                Source = source,
                VerifiedUtc = verifiedUtc,
                IsBuiltInSeed = false
            });
            if (records.Count >= MaxStoredRecords) break;
        }
        return records;
    }

    private void WriteAllUnlocked(List<VerifiedBuildRecord> records)
    {
        string dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var sb = new StringBuilder();
        for (int i = 0; i < records.Count; i++)
        {
            VerifiedBuildRecord r = records[i];
            sb.Append(Sanitize(r.Version)).Append('|')
              .Append(Sanitize(r.Sha256).ToUpperInvariant()).Append('|')
              .Append(Sanitize(r.ModuleName)).Append('|')
              .Append("0x").Append(r.StartRva.ToString("x", CultureInfo.InvariantCulture)).Append('|')
              .Append(NormalizeSource(r.Source)).Append('|')
              .Append(Sanitize(r.VerifiedUtc)).Append("\r\n");
        }
        string temp = path + ".tmp";
        File.WriteAllText(temp, sb.ToString(), new UTF8Encoding(false));
        if (File.Exists(path)) File.Replace(temp, path, null);
        else File.Move(temp, path);
    }

    private static string Sanitize(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        return value.Replace("|", "").Replace("\r", "").Replace("\n", "").Trim();
    }

    private static string NormalizeSource(string source)
    {
        if (string.Equals(source, "wpr", StringComparison.OrdinalIgnoreCase)) return "wpr";
        if (string.Equals(source, "etw", StringComparison.OrdinalIgnoreCase)) return "etw";
        return "behavior";
    }
}
