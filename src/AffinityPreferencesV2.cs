using System;
using System.Globalization;
using System.IO;
using System.Text;

internal sealed class AffinityPreferences
{
    private readonly string path;
    internal bool Enabled;
    internal int Core = -1;
    internal bool BoostPriority;
    internal string GameDirectory = "";

    internal AffinityPreferences(string path) { this.path = path; }

    internal void Load()
    {
        if (!File.Exists(path)) return;
        foreach (string line in File.ReadAllLines(path, Encoding.UTF8))
        {
            int separator = line.IndexOf('=');
            if (separator < 0) continue;
            string key = line.Substring(0, separator).Trim();
            string value = line.Substring(separator + 1).Trim();
            int n;
            if (key == "core" && int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out n)) Core = n;
            if (key == "enabled") Enabled = string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
            if (key == "boostPriority") BoostPriority = string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
            if (key == "gameDirectory") GameDirectory = value;
        }
    }

    internal void Save(bool enabled, int core)
    {
        Save(enabled, core, BoostPriority, GameDirectory);
    }

    internal void Save(bool enabled, int core, bool boostPriority)
    {
        Save(enabled, core, boostPriority, GameDirectory);
    }

    internal void Save(bool enabled, int core, bool boostPriority, string gameDirectory)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path));
        string cleanDir = string.IsNullOrEmpty(gameDirectory)
            ? ""
            : gameDirectory.Replace("\r", "").Replace("\n", "").Trim();
        // Write to a temporary file first so an interrupted write does not erase a previous preference.
        string temp = path + ".tmp";
        string content =
            "enabled=" + (enabled ? "true" : "false") + "\r\n" +
            "core=" + core.ToString(CultureInfo.InvariantCulture) + "\r\n" +
            "boostPriority=" + (boostPriority ? "true" : "false") + "\r\n" +
            "gameDirectory=" + cleanDir + "\r\n";
        File.WriteAllText(temp, content, new UTF8Encoding(false));
        if (File.Exists(path)) File.Replace(temp, path, null);
        else File.Move(temp, path);
        Enabled = enabled;
        Core = core;
        BoostPriority = boostPriority;
        GameDirectory = cleanDir;
    }
}
