using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Threading;

internal enum MapSelection { Aram, Rift, Both }

internal static class GameResources
{
    internal const string ProcessName = "League of Legends";
    internal const string Executable = ProcessName + ".exe";
    internal const string DefaultDirectory = @"D:\WeGameApps\英雄联盟\Game";

    internal static bool IsGameDirectory(string path)
    {
        return File.Exists(Path.Combine(path, Executable));
    }

    internal static string[] Files(string path, MapSelection selection, bool shared, bool shaders)
    {
        if (!IsGameDirectory(path))
            throw new DirectoryNotFoundException("找不到对局程序。请选择包含 League of Legends.exe 的 Game 文件夹。");

        var maps = Path.Combine(path, @"DATA\FINAL\Maps\Shipping");
        var files = new List<string>();
        if (selection != MapSelection.Rift) files.Add(Path.Combine(maps, "Map12.wad.client"));
        if (selection != MapSelection.Aram) files.Add(Path.Combine(maps, "Map11.wad.client"));
        if (shared) files.Add(Path.Combine(maps, "Common.wad.client"));
        if (shaders) files.Add(Path.Combine(path, @"DATA\FINAL\Shaders\Shaders.wad.client"));
        return files.ToArray();
    }
}

internal sealed class MatchWatcher
{
    private HashSet<int> previous = new HashSet<int>();

    internal int Observe(bool initial)
    {
        var current = new HashSet<int>();
        int firstNew = 0;
        foreach (var process in Process.GetProcessesByName(GameResources.ProcessName))
        {
            using (process)
            {
                int id = process.Id;
                current.Add(id);
                if (!previous.Contains(id) && firstNew == 0) firstNew = id;
            }
        }

        previous = current;
        return initial ? 0 : firstNew;
    }
}

internal static class CachePreloader
{
    private const int ChunkSize = 32 * 1024 * 1024;
    private const int BackgroundBegin = 0x00010000;
    private const int BackgroundEnd = 0x00020000;

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryRange
    {
        internal IntPtr Address;
        internal UIntPtr Length;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetThreadPriority(IntPtr thread, int priority);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PrefetchVirtualMemory(IntPtr process, UIntPtr count, ref MemoryRange range, uint flags);

    internal static void Run(string[] paths, CancellationToken cancel, Action<string, long, long> progress)
    {
        cancel.ThrowIfCancellationRequested();
        var files = new FileInfo[paths.Length];
        long total = 0;
        for (int i = 0; i < paths.Length; i++)
        {
            files[i] = new FileInfo(paths[i]);
            if (!files[i].Exists) throw new FileNotFoundException("找不到资源包 " + files[i].Name, paths[i]);
            total += files[i].Length;
        }

        IntPtr thread = GetCurrentThread();
        bool background = SetThreadPriority(thread, BackgroundBegin);
        try
        {
            long done = 0;
            foreach (var file in files)
            {
                cancel.ThrowIfCancellationRequested();
                if (file.Length == 0) continue;
                PreloadFile(file, done, total, cancel, progress);
                done += file.Length;
            }
        }
        finally
        {
            if (background) SetThreadPriority(thread, BackgroundEnd);
        }
    }

    private static unsafe void PreloadFile(FileInfo file, long done, long total, CancellationToken cancel, Action<string, long, long> progress)
    {
        using (var source = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            if (source.Length != file.Length) throw new IOException("资源包大小已变化，请更新完成后重试。" + file.Name);
            using (var mapping = MemoryMappedFile.CreateFromFile(source, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, true))
            using (var view = mapping.CreateViewAccessor(0, file.Length, MemoryMappedFileAccess.Read))
            {
                byte* address = null;
                view.SafeMemoryMappedViewHandle.AcquirePointer(ref address);
                try
                {
                    progress(file.Name, done, total);
                    IntPtr current = GetCurrentProcess();
                    for (long offset = 0; offset < file.Length; offset += ChunkSize)
                    {
                        cancel.ThrowIfCancellationRequested();
                        int bytes = (int)Math.Min(ChunkSize, file.Length - offset);
                        var range = new MemoryRange { Address = (IntPtr)(address + offset), Length = new UIntPtr((uint)bytes) };
                        if (!PrefetchVirtualMemory(current, new UIntPtr(1), ref range, 0))
                        {
                            int error = Marshal.GetLastWin32Error();
                            throw new Win32Exception(error, "Windows 无法预读 " + file.Name + "（错误 " + error + "）。");
                        }
                        cancel.ThrowIfCancellationRequested();
                        progress(file.Name, done + offset + bytes, total);
                    }
                }
                finally
                {
                    view.SafeMemoryMappedViewHandle.ReleasePointer();
                }
            }
        }
    }
}
