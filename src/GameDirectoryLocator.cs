using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security;
using Microsoft.Win32;

internal static class GameDirectoryLocator
{
    private static readonly string[] RelativePaths = new[]
    {
        @"WeGameApps\英雄联盟\Game",
        @"腾讯游戏\英雄联盟\Game",
        @"Program Files\腾讯游戏\英雄联盟\Game",
        @"Program Files (x86)\腾讯游戏\英雄联盟\Game",
        @"Riot Games\League of Legends\Game",
        @"Games\英雄联盟\Game",
        @"Games\League of Legends\Game"
    };

    internal static string Detect(string savedDirectory)
    {
        string normalized = NormalizeCandidate(savedDirectory);
        if (!string.IsNullOrEmpty(normalized)) return normalized;

        string fromRunning = DetectFromRunningProcess();
        if (!string.IsNullOrEmpty(fromRunning)) return fromRunning;

        string fromRegistry = DetectFromRegistry();
        if (!string.IsNullOrEmpty(fromRegistry)) return fromRegistry;

        string fromDrives = DetectFromFixedDrives();
        if (!string.IsNullOrEmpty(fromDrives)) return fromDrives;

        if (GameResources.IsGameDirectory(GameResources.DefaultDirectory))
            return GameResources.DefaultDirectory;

        return "";
    }

    private static string NormalizeCandidate(string candidate)
    {
        if (string.IsNullOrEmpty(candidate)) return "";
        try
        {
            string trimmed = candidate.Trim().Trim('"');
            if (trimmed.Length == 0) return "";
            if (GameResources.IsGameDirectory(trimmed)) return trimmed;
            string child = Path.Combine(trimmed, "Game");
            if (GameResources.IsGameDirectory(child)) return child;
        }
        catch (ArgumentException) { }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return "";
    }

    private static string DetectFromRunningProcess()
    {
        try
        {
            foreach (Process p in Process.GetProcessesByName(GameResources.ProcessName))
            {
                using (p)
                {
                    try
                    {
                        var info = ProcessInspector.Read(p.Id);
                        if (info.Running && !string.IsNullOrEmpty(info.Path))
                        {
                            string dir = Path.GetDirectoryName(info.Path);
                            if (!string.IsNullOrEmpty(dir) && GameResources.IsGameDirectory(dir))
                                return dir;
                        }
                    }
                    catch (Win32Exception) { }
                    catch (InvalidOperationException) { }
                    catch (ArgumentException) { }
                }
            }
        }
        catch (Exception) { }
        return "";
    }

    private static string DetectFromRegistry()
    {
        string found = ReadRegistryCandidates(Registry.CurrentUser, @"Software\Tencent\LOL", new[] { "InstallPath", "Path" });
        if (!string.IsNullOrEmpty(found)) return found;

        found = ReadRegistryCandidates(Registry.LocalMachine, @"SOFTWARE\Tencent\LOL", new[] { "InstallPath", "Path" });
        if (!string.IsNullOrEmpty(found)) return found;

        found = ReadRegistryCandidates(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Tencent\LOL", new[] { "InstallPath", "Path" });
        if (!string.IsNullOrEmpty(found)) return found;

        found = ReadRegistryCandidates(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Riot Game league_of_legends.live", new[] { "InstallLocation" });
        if (!string.IsNullOrEmpty(found)) return found;

        found = ReadRegistryCandidates(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Riot Game league_of_legends.live", new[] { "InstallLocation" });
        if (!string.IsNullOrEmpty(found)) return found;

        found = ReadRegistryCandidates(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Riot Game league_of_legends.live", new[] { "InstallLocation" });
        if (!string.IsNullOrEmpty(found)) return found;

        return "";
    }

    private static string ReadRegistryCandidates(RegistryKey root, string subKey, string[] valueNames)
    {
        try
        {
            using (RegistryKey key = root.OpenSubKey(subKey, false))
            {
                if (key == null) return "";
                for (int i = 0; i < valueNames.Length; i++)
                {
                    object val = key.GetValue(valueNames[i]);
                    string raw = val as string;
                    string valid = NormalizeCandidate(raw);
                    if (!string.IsNullOrEmpty(valid)) return valid;
                }
            }
        }
        catch (SecurityException) { }
        catch (UnauthorizedAccessException) { }
        catch (IOException) { }
        return "";
    }

    private static string DetectFromFixedDrives()
    {
        try
        {
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
                    string root = drive.RootDirectory.FullName;
                    for (int i = 0; i < RelativePaths.Length; i++)
                    {
                        string candidate = Path.Combine(root, RelativePaths[i]);
                        if (GameResources.IsGameDirectory(candidate)) return candidate;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return "";
    }
}
