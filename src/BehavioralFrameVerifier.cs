using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

internal enum BehaviorStatus
{
    Verified,
    Mismatch,
    Inconclusive,
    AccessDenied,
    Cancelled,
    ProcessExited
}

internal sealed class BehaviorVerificationResult
{
    internal BehaviorStatus Status;
    internal int EntryThreadId;
    internal int WindowThreadId;
    internal int TopCpuThreadId;
    internal string Detail;
}

internal static class BehavioralFrameVerifier
{
    private const uint ThreadQueryInformation = 0x0040;
    private const uint ThreadQueryLimitedInformation = 0x0800;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(uint access, bool inherit, uint threadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetProcessIdOfThread(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetThreadTimes(IntPtr thread, out FileTime creation, out FileTime exit, out FileTime kernel, out FileTime user);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetClientRect(IntPtr hwnd, out Rect rect);

    internal static bool IsGameLoopReady(string gameDirectory, DateTime processStartLocal)
    {
        string logPath = MatchResources.FindLog(gameDirectory, processStartLocal);
        if (string.IsNullOrEmpty(logPath) || !File.Exists(logPath)) return false;
        try
        {
            using (var stream = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var reader = new StreamReader(stream))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.IndexOf("GAMESTATE_GAMELOOP", StringComparison.OrdinalIgnoreCase) >= 0)
                        return true;
                }
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return false;
    }

    internal static int FindMainWindowThread(int pid, int minWidth, int minHeight)
    {
        int bestTid = 0;
        long bestArea = 0;

        EnumWindowsProc callback = delegate(IntPtr hwnd, IntPtr lParam)
        {
            uint winPid;
            uint tid = GetWindowThreadProcessId(hwnd, out winPid);
            if (winPid != (uint)pid || tid == 0) return true;
            if (!IsWindowVisible(hwnd)) return true;
            Rect rect;
            if (!GetClientRect(hwnd, out rect)) return true;
            int width = rect.Right - rect.Left;
            int height = rect.Bottom - rect.Top;
            if (width < minWidth || height < minHeight) return true;
            long area = (long)width * (long)height;
            if (area > bestArea)
            {
                bestArea = area;
                bestTid = unchecked((int)tid);
            }
            return true;
        };

        EnumWindows(callback, IntPtr.Zero);
        GC.KeepAlive(callback);
        if (bestTid != 0) return bestTid;

        try
        {
            using (var proc = Process.GetProcessById(pid))
            {
                IntPtr mainHwnd = proc.MainWindowHandle;
                if (mainHwnd != IntPtr.Zero && IsWindowVisible(mainHwnd))
                {
                    Rect rect;
                    if (GetClientRect(mainHwnd, out rect))
                    {
                        int width = rect.Right - rect.Left;
                        int height = rect.Bottom - rect.Top;
                        if (width >= minWidth && height >= minHeight)
                        {
                            uint winPid;
                            uint tid = GetWindowThreadProcessId(mainHwnd, out winPid);
                            if (winPid == (uint)pid && tid != 0) return unchecked((int)tid);
                        }
                    }
                }
            }
        }
        catch (ArgumentException) { }
        catch (InvalidOperationException) { }
        catch (Win32Exception) { }

        return 0;
    }

    private static bool SnapshotThreadCpuTicks(int pid, out Dictionary<int, long> ticksByTid, out bool accessDenied)
    {
        ticksByTid = new Dictionary<int, long>();
        accessDenied = false;
        int opened = 0;
        int denied = 0;
        try
        {
            if (!ProcessInspector.Read(pid).Running) return false;
            using (var proc = Process.GetProcessById(pid))
            {
                foreach (ProcessThread t in proc.Threads)
                {
                    using (t)
                    {
                        int tid = t.Id;
                        IntPtr handle = OpenThread(ThreadQueryLimitedInformation, false, (uint)tid);
                        if (handle == IntPtr.Zero)
                        {
                            int err = Marshal.GetLastWin32Error();
                            if (err == 87 || err == 5)
                            {
                                handle = OpenThread(ThreadQueryInformation, false, (uint)tid);
                            }
                            if (handle == IntPtr.Zero)
                            {
                                if (Marshal.GetLastWin32Error() == 5) denied++;
                                continue;
                            }
                        }
                        try
                        {
                            if (GetProcessIdOfThread(handle) != (uint)pid) continue;
                            FileTime c, e, k, u;
                            if (GetThreadTimes(handle, out c, out e, out k, out u))
                            {
                                long kernel = ((long)k.High << 32) | (long)k.Low;
                                long user = ((long)u.High << 32) | (long)u.Low;
                                ticksByTid[tid] = kernel + user;
                                opened++;
                            }
                        }
                        finally
                        {
                            CloseHandle(handle);
                        }
                    }
                }
            }
        }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (Win32Exception ex)
        {
            if (ex.NativeErrorCode == 5) accessDenied = true;
            return false;
        }

        if (opened == 0 && denied > 0) accessDenied = true;
        return true;
    }

    internal static BehaviorVerificationResult Verify(
        int pid,
        int entryTid,
        int rounds,
        int sampleMs,
        double minCpuMsPerRound,
        double dominanceRatio,
        int minWindowWidth,
        int minWindowHeight,
        CancellationToken cancel)
    {
        if (cancel.IsCancellationRequested)
            return new BehaviorVerificationResult { Status = BehaviorStatus.Cancelled, EntryThreadId = entryTid };

        Dictionary<int, long> prev;
        bool denied;
        if (!SnapshotThreadCpuTicks(pid, out prev, out denied))
        {
            return new BehaviorVerificationResult
            {
                Status = denied ? BehaviorStatus.AccessDenied : BehaviorStatus.ProcessExited,
                EntryThreadId = entryTid
            };
        }
        if (denied)
            return new BehaviorVerificationResult { Status = BehaviorStatus.AccessDenied, EntryThreadId = entryTid };

        bool allRoundsAgreeWithEntry = rounds > 0;
        int consistentMismatchTid = 0;
        bool allRoundsConsistentMismatch = rounds > 0;
        int lastTopTid = 0;

        for (int round = 0; round < rounds; round++)
        {
            if (cancel.WaitHandle.WaitOne(sampleMs))
                return new BehaviorVerificationResult { Status = BehaviorStatus.Cancelled, EntryThreadId = entryTid };

            Dictionary<int, long> curr;
            if (!SnapshotThreadCpuTicks(pid, out curr, out denied))
            {
                return new BehaviorVerificationResult
                {
                    Status = denied ? BehaviorStatus.AccessDenied : BehaviorStatus.ProcessExited,
                    EntryThreadId = entryTid
                };
            }
            if (denied)
                return new BehaviorVerificationResult { Status = BehaviorStatus.AccessDenied, EntryThreadId = entryTid };

            int topTid = 0;
            double topMs = 0.0;
            double secondMs = 0.0;
            double entryMs = 0.0;

            foreach (KeyValuePair<int, long> kv in curr)
            {
                long oldTicks;
                if (!prev.TryGetValue(kv.Key, out oldTicks)) continue;
                long delta = kv.Value - oldTicks;
                if (delta < 0) delta = 0;
                double ms = delta / 10000.0;
                if (kv.Key == entryTid) entryMs = ms;
                if (ms > topMs)
                {
                    secondMs = topMs;
                    topMs = ms;
                    topTid = kv.Key;
                }
                else if (ms > secondMs)
                {
                    secondMs = ms;
                }
            }

            lastTopTid = topTid;
            bool entryDominantThisRound =
                topTid == entryTid &&
                topMs >= minCpuMsPerRound &&
                (secondMs <= 0.0 || topMs >= secondMs * dominanceRatio);
            if (!entryDominantThisRound) allRoundsAgreeWithEntry = false;

            bool mismatchDominantThisRound =
                topTid != 0 &&
                topTid != entryTid &&
                topMs >= Math.Max(minCpuMsPerRound, 150.0) &&
                topMs >= Math.Max(entryMs, 1.0) * 2.0;

            if (!mismatchDominantThisRound)
            {
                allRoundsConsistentMismatch = false;
            }
            else if (consistentMismatchTid == 0)
            {
                consistentMismatchTid = topTid;
            }
            else if (consistentMismatchTid != topTid)
            {
                allRoundsConsistentMismatch = false;
            }

            prev = curr;
        }

        int windowTid = FindMainWindowThread(pid, minWindowWidth, minWindowHeight);

        if (windowTid != 0 && windowTid != entryTid)
        {
            return new BehaviorVerificationResult
            {
                Status = BehaviorStatus.Mismatch,
                EntryThreadId = entryTid,
                WindowThreadId = windowTid,
                TopCpuThreadId = lastTopTid,
                Detail = "窗口线程(" + windowTid + ")与入口线程(" + entryTid + ")不一致"
            };
        }

        if (allRoundsConsistentMismatch && consistentMismatchTid != 0)
        {
            return new BehaviorVerificationResult
            {
                Status = BehaviorStatus.Mismatch,
                EntryThreadId = entryTid,
                WindowThreadId = windowTid,
                TopCpuThreadId = consistentMismatchTid,
                Detail = "持续最高 CPU 线程(" + consistentMismatchTid + ")与入口线程(" + entryTid + ")不一致"
            };
        }

        if (allRoundsAgreeWithEntry && windowTid == entryTid)
        {
            return new BehaviorVerificationResult
            {
                Status = BehaviorStatus.Verified,
                EntryThreadId = entryTid,
                WindowThreadId = windowTid,
                TopCpuThreadId = lastTopTid,
                Detail = "入口、主窗口与 CPU 热点线程一致(" + entryTid + ")"
            };
        }

        return new BehaviorVerificationResult
        {
            Status = BehaviorStatus.Inconclusive,
            EntryThreadId = entryTid,
            WindowThreadId = windowTid,
            TopCpuThreadId = lastTopTid,
            Detail = "窗口或 CPU 采样特征尚未稳定"
        };
    }
}
