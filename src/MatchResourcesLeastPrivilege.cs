using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;

internal static class MatchResources
{
    internal sealed class Result { internal int Files, Heroes, Missing, Failed; internal bool HeroPermissionDenied; }
    private static readonly Regex Champion = new Regex(@"Champion\(([A-Za-z0-9_]+)\)", RegexOptions.Compiled);

    internal static string[] BaseFiles(string game, MapSelection map, bool shared, bool shaders)
    {
        var files = new List<string>(GameResources.Files(game, map, shared, shaders));
        string final = Path.Combine(game, @"DATA\FINAL");
        string maps = Path.Combine(final, @"Maps\Shipping");
        if (map != MapSelection.Rift) files.Add(Path.Combine(maps, "Map12.zh_CN.wad.client"));
        if (map != MapSelection.Aram) files.Add(Path.Combine(maps, "Map11.zh_CN.wad.client"));
        files.Add(Path.Combine(final, "Global.wad.client"));
        if (shaders) files.Add(Path.Combine(final, "ShaderCache.dx11.wad.client"));
        return files.ToArray();
    }

    internal static int FindCurrentProcess(string game)
    {
        string expected = Path.GetFullPath(Path.Combine(game, GameResources.Executable));
        int found = 0;
        Win32Exception denied = null;
        foreach (var process in Process.GetProcessesByName(GameResources.ProcessName))
        {
            using (process)
            {
                try
                {
                    var info = ProcessInspector.Read(process.Id);
                    if (info.Running && String.Equals(Path.GetFullPath(info.Path), expected, StringComparison.OrdinalIgnoreCase))
                    {
                        if (found != 0) return 0;
                        found = process.Id;
                    }
                }
                catch (Win32Exception ex) { if (ex.NativeErrorCode == 5) denied = ex; }
                catch (InvalidOperationException) { }
            }
        }
        if (found == 0 && denied != null) throw denied;
        return found;
    }

    internal static string ProcessKey(int pid, string game)
    {
        try
        {
            using (var p = Process.GetProcessById(pid))
            {
                var info = ProcessInspector.Read(p.Id);
                if (!info.Running || !String.Equals(Path.GetFullPath(info.Path), Path.GetFullPath(Path.Combine(game, GameResources.Executable)), StringComparison.OrdinalIgnoreCase)) return "";
                return p.Id + ":" + info.StartedUtc.Ticks;
            }
        }
        catch (ArgumentException) { return ""; }
        catch (InvalidOperationException) { return ""; }
        catch (Win32Exception ex) { if (ex.NativeErrorCode == 5) throw; return ""; }
    }

    internal static Result Run(string game, string[] baseFiles, int pid, CancellationToken cancel, Action<string,int> progress)
    {
        var result = new Result();
        var processed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var champions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new Queue<string>();
        DateTime start = DateTime.MaxValue;
        string selectedLog = null;
        var rosterClock = Stopwatch.StartNew();
        long lastCheck = -1000, lastNewHero = 0;
        if (pid != 0)
        {
            try
            {
                using (Process process = Process.GetProcessById(pid))
                {
                    var info = ProcessInspector.Read(process.Id);
                    if (!info.Running || !String.Equals(Path.GetFullPath(info.Path), Path.GetFullPath(Path.Combine(game, GameResources.Executable)), StringComparison.OrdinalIgnoreCase)) pid = 0;
                    else start = info.StartedUtc.ToLocalTime();
                }
            }
            catch (Win32Exception ex) { result.HeroPermissionDenied = ex.NativeErrorCode == 5; pid = 0; }
            catch (ArgumentException) { pid = 0; }
            catch (InvalidOperationException) { pid = 0; }
        }
        Action poll = delegate
        {
            if (pid == 0 || rosterClock.ElapsedMilliseconds - lastCheck < 200) return;
            lastCheck = rosterClock.ElapsedMilliseconds;
            if (selectedLog == null) selectedLog = FindLog(game, start);
            if (selectedLog == null) return;
            foreach (string name in ReadRoster(selectedLog))
            {
                if (!champions.Add(name)) continue;
                lastNewHero = rosterClock.ElapsedMilliseconds;
                string folder = Path.Combine(game, @"DATA\FINAL\Champions");
                pending.Enqueue(Path.Combine(folder, name + ".wad.client"));
                pending.Enqueue(Path.Combine(folder, name + ".zh_CN.wad.client"));
            }
            result.Heroes = champions.Count;
        };
        Action<string, bool> prefetch = delegate(string path, bool hero)
        {
            cancel.ThrowIfCancellationRequested();
            if (!processed.Add(path)) return;
            if (!File.Exists(path)) { result.Missing++; return; }
            try
            {
                CachePreloader.Run(new[] { path }, cancel, (name, done, total) =>
                    progress((hero ? "英雄资源 · " : "地图及共用 · ") + name, total == 0 ? 100 : (int)(done * 100 / total)));
                result.Files++;
            }
            catch (OperationCanceledException) { throw; }
            catch (IOException) { result.Failed++; }
            catch (UnauthorizedAccessException) { result.Failed++; }
            catch (Win32Exception) { result.Failed++; }
        };
        Action drain = delegate
        {
            while (pending.Count != 0) prefetch(pending.Dequeue(), true);
        };
        foreach (string path in baseFiles)
        {
            cancel.ThrowIfCancellationRequested();
            poll(); drain();
            if (!processed.Add(path)) continue;
            if (!File.Exists(path)) { result.Missing++; continue; }
            try
            {
                CachePreloader.Run(new[] { path }, cancel, (name, done, total) =>
                {
                    poll(); drain();
                    progress("地图及共用 · " + name, total == 0 ? 100 : (int)(done * 100 / total));
                });
                result.Files++;
            }
            catch (OperationCanceledException) { throw; }
            catch (IOException) { result.Failed++; }
            catch (UnauthorizedAccessException) { result.Failed++; }
            catch (Win32Exception) { result.Failed++; }
        }
        if (pid != 0)
        {
            while (rosterClock.ElapsedMilliseconds < 120000)
            {
                cancel.ThrowIfCancellationRequested();
                poll(); drain();
                if (champions.Count > 0 && rosterClock.ElapsedMilliseconds - lastNewHero >= 3000) break;
                try { var current = ProcessInspector.Read(pid); if (!current.Running || current.StartedUtc != start.ToUniversalTime()) break; }
                catch (ArgumentException) { break; }
                catch (InvalidOperationException) { break; }
                catch (Win32Exception) { break; }
                progress("等待本局英雄名单…", 100);
                cancel.WaitHandle.WaitOne(200);
            }
        }
        return result;
    }

    internal static string FindLog(string game, DateTime processStart)
    {
        string folder = Path.Combine(game, @"Logs\GameLogs");
        if (!Directory.Exists(folder)) return null;
        string chosen = null;
        DateTime chosenTime = DateTime.MaxValue;
        foreach (string dir in Directory.GetDirectories(folder))
        {
            DateTime stamp;
            if (!DateTime.TryParseExact(Path.GetFileName(dir), "yyyy-MM-dd'T'HH-mm-ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out stamp)) continue;
            if (stamp < processStart.AddSeconds(-2) || stamp > DateTime.Now.AddSeconds(2) || stamp >= chosenTime) continue;
            string[] files = Directory.GetFiles(dir, "*_r3dlog.txt");
            if (files.Length != 1) continue;
            chosen = files[0]; chosenTime = stamp;
        }
        return chosen;
    }

    internal static IEnumerable<string> ReadRoster(string path)
    {
        var names = new List<string>();
        try
        {
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var reader = new StreamReader(file))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.IndexOf("ROST| CONNECTION READY", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    Match match = Champion.Match(line);
                    if (match.Success) names.Add(match.Groups[1].Value);
                }
            }
        }
        catch (IOException) { }
        return names;
    }
}
