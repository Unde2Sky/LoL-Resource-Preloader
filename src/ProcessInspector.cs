using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

internal static class ProcessInspector
{
#if TEST
    internal static readonly HashSet<int> SimulatedDenied = new HashSet<int>();
#endif
    private const uint QueryLimited = 0x1000;
    private const uint StillActive = 259;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime { public uint Low; public uint High; }
    internal sealed class Info { internal string Path; internal DateTime StartedUtc; internal bool Running; }

    [DllImport("kernel32.dll", SetLastError=true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder image, ref int size);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetProcessTimes(IntPtr process, out FileTime create, out FileTime exit, out FileTime kernel, out FileTime user);
    [DllImport("kernel32.dll", SetLastError=true)] private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);

    internal static Info Read(int pid)
    {
#if TEST
        if (SimulatedDenied.Contains(pid)) throw new Win32Exception(5);
#endif
        IntPtr handle = OpenProcess(QueryLimited, false, pid);
        if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var path = new StringBuilder(32768);
            int length = path.Capacity;
            if (!QueryFullProcessImageName(handle, 0, path, ref length)) throw new Win32Exception(Marshal.GetLastWin32Error());
            FileTime created, ended, kernel, user;
            if (!GetProcessTimes(handle, out created, out ended, out kernel, out user)) throw new Win32Exception(Marshal.GetLastWin32Error());
            uint exitCode;
            if (!GetExitCodeProcess(handle, out exitCode)) throw new Win32Exception(Marshal.GetLastWin32Error());
            long ft = ((long)created.High << 32) | created.Low;
            return new Info { Path = path.ToString(), StartedUtc = DateTime.FromFileTimeUtc(ft), Running = exitCode == StillActive };
        }
        finally { CloseHandle(handle); }
    }
}
