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
    internal long EntryCreationTime;
    internal int WindowThreadId;
    internal int TopCpuThreadId;
    internal string Detail;
}

internal static class BehavioralFrameVerifier
{
    private const uint ThreadQueryInformation = 0x0040;
    private const uint ThreadQueryLimitedInformation = 0x0800;
    private const uint StillActive = 259;

#if TEST
    internal static int SimulateDeniedThreadId = 0;
    internal static int SimulateIncompleteThreadId = 0;
    internal static int SimulatePidQueryZeroThreadId = 0;
    internal static int SimulateRound2TopTidReuseFromTid = 0;
    internal static bool SimulatePostLoopEntryExited = false;
    internal static bool SimulateEmptySnapshotExited = false;
#endif

    private enum SnapshotStatus
    {
        Complete,
        ProcessExited,
        AccessDenied,
        Incomplete
    }

    private struct ThreadCpuSample
    {
        internal long CpuTicks;
        internal long CreationTime;
    }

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

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeThread(IntPtr thread, out uint exitCode);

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

    private static SnapshotStatus SnapshotThreadCpuTicks(int pid, out Dictionary<int, ThreadCpuSample> samplesByTid, out long snapshotTimeUtc)
    {
        samplesByTid = new Dictionary<int, ThreadCpuSample>();
        snapshotTimeUtc = DateTime.UtcNow.ToFileTimeUtc();
        bool sawAccessDenied = false;
        bool sawIncomplete = false;
        try
        {
            if (!ProcessInspector.Read(pid).Running) return SnapshotStatus.ProcessExited;
            using (var proc = Process.GetProcessById(pid))
            {
                foreach (ProcessThread t in proc.Threads)
                {
                    using (t)
                    {
                        int tid = t.Id;
#if TEST
                        if (SimulateDeniedThreadId != 0 && tid == SimulateDeniedThreadId)
                        {
                            sawAccessDenied = true;
                            continue;
                        }
                        if (SimulateIncompleteThreadId != 0 && tid == SimulateIncompleteThreadId)
                        {
                            sawIncomplete = true;
                            continue;
                        }
#endif
                        IntPtr handle = OpenThread(ThreadQueryLimitedInformation, false, (uint)tid);
                        if (handle == IntPtr.Zero)
                        {
                            int err = Marshal.GetLastWin32Error();
                            if (err == 87 || err == 5)
                            {
                                handle = OpenThread(ThreadQueryInformation, false, (uint)tid);
                                if (handle == IntPtr.Zero) err = Marshal.GetLastWin32Error();
                            }
                            if (handle == IntPtr.Zero)
                            {
                                if (err == 87) continue;
                                if (err == 5) sawAccessDenied = true;
                                else sawIncomplete = true;
                                continue;
                            }
                        }
                        try
                        {
                            uint ownerPid = GetProcessIdOfThread(handle);
                            int pidErr = ownerPid == 0 ? Marshal.GetLastWin32Error() : 0;
#if TEST
                            if (SimulatePidQueryZeroThreadId != 0 && tid == SimulatePidQueryZeroThreadId)
                            {
                                ownerPid = 0;
                                pidErr = 0;
                            }
#endif
                            if (ownerPid == 0)
                            {
                                uint ec;
                                if (GetExitCodeThread(handle, out ec) && ec != StillActive) continue;
                                if (pidErr == 5) sawAccessDenied = true;
                                else sawIncomplete = true;
                                continue;
                            }
                            if (ownerPid != (uint)pid) continue;
                            uint exitCode;
                            if (!GetExitCodeThread(handle, out exitCode))
                            {
                                sawIncomplete = true;
                                continue;
                            }
                            if (exitCode != StillActive) continue;
                            FileTime c, e, k, u;
                            if (!GetThreadTimes(handle, out c, out e, out k, out u))
                            {
                                if (GetExitCodeThread(handle, out exitCode) && exitCode != StillActive) continue;
                                sawIncomplete = true;
                                continue;
                            }
                            long creationTime = ((long)c.High << 32) | (long)c.Low;
                            if (creationTime <= 0)
                            {
                                sawIncomplete = true;
                                continue;
                            }
                            long kernel = ((long)k.High << 32) | (long)k.Low;
                            long user = ((long)u.High << 32) | (long)u.Low;
                            samplesByTid[tid] = new ThreadCpuSample
                            {
                                CpuTicks = kernel + user,
                                CreationTime = creationTime
                            };
                        }
                        finally
                        {
                            CloseHandle(handle);
                        }
                    }
                }
            }
#if TEST
            if (SimulateEmptySnapshotExited)
            {
                samplesByTid.Clear();
                sawAccessDenied = false;
                sawIncomplete = false;
                bool dummy = ProcessInspector.Read(int.MaxValue).Running;
                return dummy ? SnapshotStatus.Incomplete : SnapshotStatus.ProcessExited;
            }
#endif
            if (sawAccessDenied) return SnapshotStatus.AccessDenied;
            if (sawIncomplete) return SnapshotStatus.Incomplete;
            if (samplesByTid.Count == 0)
                return ProcessInspector.Read(pid).Running ? SnapshotStatus.Incomplete : SnapshotStatus.ProcessExited;
            return SnapshotStatus.Complete;
        }
        catch (ArgumentException) { return SnapshotStatus.ProcessExited; }
        catch (InvalidOperationException) { return SnapshotStatus.ProcessExited; }
        catch (Win32Exception ex)
        {
            if (ex.NativeErrorCode == 5) return SnapshotStatus.AccessDenied;
            if (ex.NativeErrorCode == 87) return SnapshotStatus.ProcessExited;
            return SnapshotStatus.Incomplete;
        }
    }

    private static bool IsSameThreadInstanceAlive(int pid, int tid, long expectedCreationTime)
    {
        if (tid == 0 || expectedCreationTime <= 0) return false;
        IntPtr handle = OpenThread(ThreadQueryLimitedInformation, false, (uint)tid);
        if (handle == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == 87 || err == 5) handle = OpenThread(ThreadQueryInformation, false, (uint)tid);
            if (handle == IntPtr.Zero) return false;
        }
        try
        {
            if (GetProcessIdOfThread(handle) != (uint)pid) return false;
            uint exitCode;
            if (!GetExitCodeThread(handle, out exitCode) || exitCode != StillActive) return false;
            FileTime c, e, k, u;
            if (!GetThreadTimes(handle, out c, out e, out k, out u)) return false;
            long creationTime = ((long)c.High << 32) | (long)c.Low;
            return creationTime == expectedCreationTime;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    internal static BehaviorVerificationResult Verify(
        int pid,
        int entryTid,
        long entryCreationTime,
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
        if (entryTid == 0 || entryCreationTime <= 0)
            return new BehaviorVerificationResult { Status = BehaviorStatus.Inconclusive, EntryThreadId = entryTid, Detail = "入口线程实例已变化" };

        Dictionary<int, ThreadCpuSample> prev;
        long prevSnapshotUtc;
        SnapshotStatus initStatus = SnapshotThreadCpuTicks(pid, out prev, out prevSnapshotUtc);
        if (initStatus != SnapshotStatus.Complete)
        {
            return new BehaviorVerificationResult
            {
                Status = initStatus == SnapshotStatus.AccessDenied
                    ? BehaviorStatus.AccessDenied
                    : (initStatus == SnapshotStatus.ProcessExited ? BehaviorStatus.ProcessExited : BehaviorStatus.Inconclusive),
                EntryThreadId = entryTid,
                Detail = initStatus == SnapshotStatus.Incomplete ? "部分存活线程未能完成 CPU 采样" : null
            };
        }

        ThreadCpuSample prevEntrySample;
        if (!prev.TryGetValue(entryTid, out prevEntrySample) || prevEntrySample.CreationTime != entryCreationTime)
        {
            return new BehaviorVerificationResult
            {
                Status = BehaviorStatus.Inconclusive,
                EntryThreadId = entryTid,
                Detail = "入口线程实例已变化"
            };
        }

        bool allRoundsAgreeWithEntry = rounds > 0;
        int consistentMismatchTid = 0;
        long consistentMismatchCreationTime = 0;
        bool allRoundsConsistentMismatch = rounds > 0;
        int lastTopTid = 0;

        for (int round = 0; round < rounds; round++)
        {
            if (cancel.WaitHandle.WaitOne(sampleMs))
                return new BehaviorVerificationResult { Status = BehaviorStatus.Cancelled, EntryThreadId = entryTid, EntryCreationTime = entryCreationTime };

            Dictionary<int, ThreadCpuSample> curr;
            long currSnapshotUtc;
            SnapshotStatus currStatus = SnapshotThreadCpuTicks(pid, out curr, out currSnapshotUtc);
            if (currStatus != SnapshotStatus.Complete)
            {
                return new BehaviorVerificationResult
                {
                    Status = currStatus == SnapshotStatus.AccessDenied
                        ? BehaviorStatus.AccessDenied
                        : (currStatus == SnapshotStatus.ProcessExited ? BehaviorStatus.ProcessExited : BehaviorStatus.Inconclusive),
                    EntryThreadId = entryTid,
                    EntryCreationTime = entryCreationTime,
                    Detail = currStatus == SnapshotStatus.Incomplete ? "部分存活线程未能完成 CPU 采样" : null
                };
            }

            ThreadCpuSample currEntrySample;
            if (!curr.TryGetValue(entryTid, out currEntrySample) || currEntrySample.CreationTime != entryCreationTime)
            {
                return new BehaviorVerificationResult
                {
                    Status = BehaviorStatus.Inconclusive,
                    EntryThreadId = entryTid,
                    EntryCreationTime = entryCreationTime,
                    Detail = "入口线程实例已变化"
                };
            }

#if TEST
            if (round == 1 && SimulateRound2TopTidReuseFromTid != 0)
            {
                ThreadCpuSample reusedSample;
                if (curr.TryGetValue(SimulateRound2TopTidReuseFromTid, out reusedSample))
                {
                    reusedSample.CreationTime = currSnapshotUtc + 1000L;
                    reusedSample.CpuTicks = Math.Max(reusedSample.CpuTicks, 5000000L);
                    curr[SimulateRound2TopTidReuseFromTid] = reusedSample;
                    prevSnapshotUtc = currSnapshotUtc;
                }
            }
#endif

            int topTid = 0;
            long topCreationTime = 0;
            double topMs = 0.0;
            double secondMs = 0.0;
            double entryMs = 0.0;

            foreach (KeyValuePair<int, ThreadCpuSample> kv in curr)
            {
                long delta;
                ThreadCpuSample oldSample;
                if (prev.TryGetValue(kv.Key, out oldSample) && oldSample.CreationTime == kv.Value.CreationTime)
                {
                    delta = kv.Value.CpuTicks - oldSample.CpuTicks;
                }
                else if (kv.Key != entryTid && kv.Value.CreationTime >= prevSnapshotUtc)
                {
                    delta = kv.Value.CpuTicks;
                }
                else
                {
                    continue;
                }
                if (delta < 0) delta = 0;
                double ms = delta / 10000.0;
                if (kv.Key == entryTid) entryMs = ms;
                if (ms > topMs)
                {
                    secondMs = topMs;
                    topMs = ms;
                    topTid = kv.Key;
                    topCreationTime = kv.Value.CreationTime;
                }
                else if (ms > secondMs)
                {
                    secondMs = ms;
                }
            }

            lastTopTid = topTid;
            bool entryDominantThisRound =
                topTid == entryTid &&
                topCreationTime == entryCreationTime &&
                topMs >= minCpuMsPerRound &&
                (secondMs <= 0.0 || topMs >= secondMs * dominanceRatio);
            if (!entryDominantThisRound) allRoundsAgreeWithEntry = false;

            bool mismatchDominantThisRound =
                topTid != 0 &&
                topCreationTime > 0 &&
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
                consistentMismatchCreationTime = topCreationTime;
            }
            else if (consistentMismatchTid != topTid || consistentMismatchCreationTime != topCreationTime)
            {
                allRoundsConsistentMismatch = false;
            }

            prev = curr;
            prevSnapshotUtc = currSnapshotUtc;
        }

        int windowTid = FindMainWindowThread(pid, minWindowWidth, minWindowHeight);

#if TEST
        if (SimulatePostLoopEntryExited)
        {
            return new BehaviorVerificationResult
            {
                Status = BehaviorStatus.Inconclusive,
                EntryThreadId = entryTid,
                EntryCreationTime = entryCreationTime,
                WindowThreadId = windowTid,
                TopCpuThreadId = lastTopTid,
                Detail = "入口线程实例已变化"
            };
        }
#endif
        if (!IsSameThreadInstanceAlive(pid, entryTid, entryCreationTime))
        {
            return new BehaviorVerificationResult
            {
                Status = BehaviorStatus.Inconclusive,
                EntryThreadId = entryTid,
                EntryCreationTime = entryCreationTime,
                WindowThreadId = windowTid,
                TopCpuThreadId = lastTopTid,
                Detail = "入口线程实例已变化"
            };
        }

        if (windowTid != 0 && windowTid != entryTid)
        {
            return new BehaviorVerificationResult
            {
                Status = BehaviorStatus.Mismatch,
                EntryThreadId = entryTid,
                EntryCreationTime = entryCreationTime,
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
                EntryCreationTime = entryCreationTime,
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
                EntryCreationTime = entryCreationTime,
                WindowThreadId = windowTid,
                TopCpuThreadId = lastTopTid,
                Detail = "入口、主窗口与 CPU 热点线程一致(" + entryTid + ")"
            };
        }

        return new BehaviorVerificationResult
        {
            Status = BehaviorStatus.Inconclusive,
            EntryThreadId = entryTid,
            EntryCreationTime = entryCreationTime,
            WindowThreadId = windowTid,
            TopCpuThreadId = lastTopTid,
            Detail = "窗口或 CPU 采样特征尚未稳定"
        };
    }
}
