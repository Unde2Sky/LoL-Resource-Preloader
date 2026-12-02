using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

internal static class GameThreadAffinity
{
    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint ThreadQueryInformation = 0x0040;
    private const uint ThreadSetInformation = 0x0020;
    private const uint ThreadSetLimitedInformation = 0x0400;
    private const uint ThreadQueryLimitedInformation = 0x0800;
    private const uint StillActive = 259;
    private const uint StatusAccessDeniedNt = 0xC0000022u;
    private const int ThreadPriorityNormal = 0;
    private const int ThreadPriorityAboveNormal = 1;
    private const int ThreadPriorityErrorReturn = 0x7FFFFFFF;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;
    }

    private enum ThreadStartQueryStatus
    {
        Resolved,
        NotTargetAlive,
        AccessDenied,
        UnknownAlive
    }

    private enum HandleIdentityStatus
    {
        AliveMatchPid,
        ConfirmedExitedOrOtherPid,
        QueryFailed
    }

    private enum ThreadIdentityQueryStatus
    {
        Alive,
        ConfirmedExitedOrOtherPid,
        AccessDenied,
        QueryFailed
    }

    private sealed class BoundThreadRecord
    {
        internal string Key;
        internal int Pid;
        internal long ProcessStartTicks;
        internal int Tid;
        internal long CreationTime;
        internal ulong OriginalAffinityMask;
        internal int OriginalPriority;
        internal ulong AppliedAffinityMask;
        internal int AppliedPriority;
        internal bool AffinityModified;
        internal bool PriorityModified;
        internal bool NeedsRestore;
        internal DateTime NextRestoreAttemptUtc;
        internal long BindEpoch;

        internal BoundThreadRecord Clone()
        {
            return new BoundThreadRecord
            {
                Key = Key,
                Pid = Pid,
                ProcessStartTicks = ProcessStartTicks,
                Tid = Tid,
                CreationTime = CreationTime,
                OriginalAffinityMask = OriginalAffinityMask,
                OriginalPriority = OriginalPriority,
                AppliedAffinityMask = AppliedAffinityMask,
                AppliedPriority = AppliedPriority,
                AffinityModified = AffinityModified,
                PriorityModified = PriorityModified,
                NeedsRestore = NeedsRestore,
                NextRestoreAttemptUtc = NextRestoreAttemptUtc,
                BindEpoch = BindEpoch
            };
        }
    }

    internal static string StorePath = VerifiedBuildStore.DefaultPath();
    internal static int ReadyFallbackMs = 25000;
    internal static int ZeroCandidateGraceMs = 5000;
    internal static int EtwDurationMs = 4000;
    internal static int BehaviorRounds = 2;
    internal static int BehaviorSampleMs = 1500;
    internal static double BehaviorMinCpuMs = 150.0;
    internal static double BehaviorDominanceRatio = 1.35;
    internal static int MinWindowWidth = 320;
    internal static int MinWindowHeight = 200;
    internal static int RetryDelayMs = 5000;
    internal static int MaxRetries = 12;
    internal static int DirectEtwVerifyIntervalMs = 30000;
    internal static int DeniedRetryBackoffMs = 15000;
    internal static int CachedRvaBlockTtlMs = 30000;

#if TEST
    internal static Func<int, int, CancellationToken, EtwCalibrationResult> EtwCaptureOverride = null;
    internal static bool SimulateModuleAccessDenied = false;
    internal static bool SimulateThreadStartDenied = false;
    internal static int SimulateThreadStartUnknownTid = 0;
    internal static int SimulatePidQueryZeroTid = 0;
    internal static int SimulateExitedTid = 0;
    internal static bool SimulateHandleIdentityQueryFailed = false;
    internal static bool SimulateFullOpenThreadDenied = false;
    internal static bool SimulateAllOpenThreadDenied = false;
    internal static bool SimulateBindOpenThreadDenied = false;
    internal static bool SimulateRestoreOpenThreadDenied = false;
    internal static bool SimulateSetPriorityFailed = false;
    internal static bool SimulateGetPriorityFailed = false;
    internal static bool SimulateTerminatingOnSetAffinity = false;
    internal static int BindOpenAttempts = 0;
    internal static int IdentityOpenAttempts = 0;
    internal static int ThreadStartScanAttempts = 0;
    internal static Action OnBeforeBindInsideMutationLock = null;
    internal static Action OnAfterBindBeforeCommit = null;
#endif

    // Lock order:
    //   StoreOpLock -> StateLock
    //   ThreadMutationLock -> StateLock
    // Never nest StoreOpLock and ThreadMutationLock.
    // StateLock is always a leaf lock and never performs I/O or Win32 handle calls.
    private static readonly object StoreOpLock = new object();
    private static readonly object ThreadMutationLock = new object();
    private static readonly object StateLock = new object();
    private static readonly int Group0ProcessorLimit = Math.Min(CpuTopology.Detect().Group0ProcessorCount, 64);

    private static readonly Dictionary<string, BoundThreadRecord> sessionThreads =
        new Dictionary<string, BoundThreadRecord>(StringComparer.Ordinal);
    private static readonly HashSet<string> invalidatedRecordKeys =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> etwNegatedRvaKeys =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    private static long calibGeneration;
    private static long targetEpoch;
    private static long calibSeq;
    private static long activeCalibId;
    private static long reverifySeq;
    private static long activeReverifyId;
    private static long upgradeSeq;
    private static long activeUpgradeId;
    private static string activeProcessKey = "";
    private static string appliedKey = "";
    private static bool appliedPriorityFailed;
    private static DateTime priorityRetryUntilUtc = DateTime.MinValue;
    private static int directEtwTid;
    private static long directEtwCreationTime;
    private static string directEtwReason = "";
    private static DateTime directEtwLastVerifyUtc = DateTime.MinValue;
    private static DateTime cachedRvaBlockedUntilUtc = DateTime.MinValue;
    private static bool ignoreBuiltInSeedsForSession;
    private static string zeroCandidateRecordKey = "";
    private static DateTime zeroCandidateReadySinceUtc = DateTime.MinValue;
    private static string deniedBindKey = "";
    private static string deniedBindStatus = "";
    private static DateTime deniedBindUntilUtc = DateTime.MinValue;
    private static string lastCalibrationDeniedStatus = "";
    private static string mismatchMessage;
    private static int mismatchEntryTid;
    private static long mismatchEntryCreationTime;
    private static string mismatchRvaKey = "";
    private static int retryCount;
    private static DateTime nextRetryUtc = DateTime.MinValue;
    private static bool etwUpgradeAttempted;
    private static bool forceRecalibrateActive;
    private static string liveStatus = "";
    private static CancellationTokenSource calibCts;
    private static Task calibTask;
    private static CancellationTokenSource reverifyCts;
    private static Task reverifyTask;
    private static CancellationTokenSource upgradeCts;
    private static Task upgradeTask;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessAffinityMask(IntPtr hProcess, out UIntPtr lpProcessAffinityMask, out UIntPtr lpSystemAffinityMask);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(uint access, bool inherit, uint id);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetProcessIdOfThread(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetThreadTimes(IntPtr thread, out FileTime creation, out FileTime exit, out FileTime kernel, out FileTime user);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeThread(IntPtr thread, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr SetThreadAffinityMask(IntPtr thread, UIntPtr mask);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetThreadPriority(IntPtr thread, int priority);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetThreadPriority(IntPtr thread);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(IntPtr thread, int infoClass, out IntPtr information, int length, out int returnLength);

#if TEST
    internal static int PendingRestoreCount()
    {
        lock (StateLock)
        {
            int count = 0;
            foreach (BoundThreadRecord r in sessionThreads.Values)
            {
                if (r.NeedsRestore) count++;
            }
            return count;
        }
    }

    internal static bool HasActiveCalibrationCts()
    {
        lock (StateLock)
        {
            return calibCts != null || calibTask != null;
        }
    }

    internal static void BumpTargetEpochForTest()
    {
        lock (StateLock)
        {
            targetEpoch++;
        }
    }
#endif

    internal static bool HasPendingRestores()
    {
        lock (StateLock)
        {
            foreach (BoundThreadRecord r in sessionThreads.Values)
            {
                if (r.NeedsRestore) return true;
            }
            return false;
        }
    }

    internal static bool PumpPendingRestores()
    {
        bool hasDue;
        lock (StateLock)
        {
            hasDue = HasDuePendingRestoresLocked(DateTime.UtcNow);
        }
        if (hasDue) FlushPendingRestores(false);
        return HasPendingRestores();
    }

    internal static long ReadEntryPointRva(string path)
    {
        using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var reader = new BinaryReader(file))
        {
            if (file.Length < 64 || reader.ReadUInt16() != 0x5a4d) throw new InvalidDataException("游戏程序头格式无效。");
            file.Position = 0x3c;
            uint pe = reader.ReadUInt32();
            if (pe > file.Length - 24) throw new InvalidDataException("游戏程序头位置无效。");
            file.Position = pe;
            if (reader.ReadUInt32() != 0x00004550 || reader.ReadUInt16() != 0x8664) throw new InvalidDataException("游戏程序不是有效的 64 位 PE 文件。");
            ushort sections = reader.ReadUInt16();
            file.Position += 12;
            ushort optionalSize = reader.ReadUInt16();
            file.Position += 2;
            long optional = file.Position;
            if (sections == 0 || sections > 96 || optionalSize < 60 || optional + optionalSize + sections * 40L > file.Length)
                throw new InvalidDataException("游戏程序头不完整。");
            if (reader.ReadUInt16() != 0x20b) throw new InvalidDataException("游戏程序格式不支持。");
            file.Position = optional + 16;
            uint entry = reader.ReadUInt32();
            file.Position = optional + 56;
            uint sizeOfImage = reader.ReadUInt32();
            if (entry == 0 || entry >= sizeOfImage) throw new InvalidDataException("游戏程序入口地址无效。");
            file.Position = optional + optionalSize;
            for (int i = 0; i < sections; i++)
            {
                long section = file.Position;
                file.Position = section + 8;
                uint virtualSize = reader.ReadUInt32();
                uint virtualAddress = reader.ReadUInt32();
                uint rawSize = reader.ReadUInt32();
                file.Position = section + 36;
                uint flags = reader.ReadUInt32();
                if ((flags & 0x20000000) != 0 && entry >= virtualAddress && (ulong)entry < (ulong)virtualAddress + Math.Max(virtualSize, rawSize))
                    return entry;
                file.Position = section + 40;
            }
            throw new InvalidDataException("游戏程序入口不在可执行区域。");
        }
    }

    internal static bool ModifiedAfterStart(DateTime lastWriteUtc, DateTime processStartUtc)
    {
        return lastWriteUtc > processStartUtc.AddSeconds(2);
    }

    internal static void Shutdown()
    {
        Task tCalib;
        Task tReverify;
        Task tUpgrade;
        lock (StateLock)
        {
            tCalib = calibTask;
            tReverify = reverifyTask;
            tUpgrade = upgradeTask;
        }
        Cancel();
        DxgiEtwCalibrator.StopActiveSessionImmediate();

        var waitList = new List<Task>();
        if (tCalib != null && !tCalib.IsCompleted) waitList.Add(tCalib);
        if (tReverify != null && !tReverify.IsCompleted) waitList.Add(tReverify);
        if (tUpgrade != null && !tUpgrade.IsCompleted) waitList.Add(tUpgrade);
        if (waitList.Count > 0)
        {
            try { Task.WaitAll(waitList.ToArray(), 300); }
            catch (AggregateException) { }
        }
    }

    internal static void Cancel()
    {
        CancellationTokenSource oldCts;
        CancellationTokenSource oldReverifyCts;
        CancellationTokenSource oldUpgradeCts;
        lock (StateLock)
        {
            calibGeneration++;
            targetEpoch++;
            oldCts = calibCts;
            calibCts = null;
            calibTask = null;
            activeCalibId = 0;
            oldReverifyCts = reverifyCts;
            reverifyCts = null;
            reverifyTask = null;
            activeReverifyId = 0;
            oldUpgradeCts = upgradeCts;
            upgradeCts = null;
            upgradeTask = null;
            activeUpgradeId = 0;
            MarkAllThreadsForRestoreLocked(true);
            ResetSessionFieldsLocked();
            activeProcessKey = "";
        }
        CancelQuietly(oldCts);
        CancelQuietly(oldReverifyCts);
        CancelQuietly(oldUpgradeCts);
        FlushPendingRestores(true);
    }

    internal static void ForceRecalibrate(string gameDirectory)
    {
        CancellationTokenSource oldCts;
        CancellationTokenSource oldReverifyCts;
        CancellationTokenSource oldUpgradeCts;
        lock (StateLock)
        {
            calibGeneration++;
            targetEpoch++;
            oldCts = calibCts;
            calibCts = null;
            calibTask = null;
            activeCalibId = 0;
            oldReverifyCts = reverifyCts;
            reverifyCts = null;
            reverifyTask = null;
            activeReverifyId = 0;
            oldUpgradeCts = upgradeCts;
            upgradeCts = null;
            upgradeTask = null;
            activeUpgradeId = 0;
            MarkAllThreadsForRestoreLocked(true);
            appliedKey = "";
            appliedPriorityFailed = false;
            priorityRetryUntilUtc = DateTime.MinValue;
            directEtwTid = 0;
            directEtwCreationTime = 0;
            directEtwReason = "";
            directEtwLastVerifyUtc = DateTime.MinValue;
            cachedRvaBlockedUntilUtc = DateTime.MinValue;
            invalidatedRecordKeys.Clear();
            etwNegatedRvaKeys.Clear();
            ignoreBuiltInSeedsForSession = true;
            zeroCandidateRecordKey = "";
            zeroCandidateReadySinceUtc = DateTime.MinValue;
            ClearDeniedBindLocked();
            lastCalibrationDeniedStatus = "";
            mismatchMessage = null;
            mismatchEntryTid = 0;
            mismatchEntryCreationTime = 0;
            mismatchRvaKey = "";
            retryCount = 0;
            nextRetryUtc = DateTime.MinValue;
            etwUpgradeAttempted = false;
            forceRecalibrateActive = true;
            liveStatus = "正在准备重新标定出帧线程…";
        }
        CancelQuietly(oldCts);
        CancelQuietly(oldReverifyCts);
        CancelQuietly(oldUpgradeCts);
        FlushPendingRestores(true);

        if (!string.IsNullOrEmpty(gameDirectory))
        {
            string expected = Path.GetFullPath(Path.Combine(gameDirectory, GameResources.Executable));
            if (File.Exists(expected))
            {
                try
                {
                    string sha = VerifiedBuildStore.ComputeFileSha256Cached(expected);
                    lock (StoreOpLock)
                    {
                        new VerifiedBuildStore(StorePath).RemoveBySha256(sha);
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    internal static string Tick(string gameDirectory, int cpu, bool boostPriority)
    {
        if (cpu < 0 || cpu >= 64 || cpu >= Group0ProcessorLimit)
            return "线程绑定未执行：所选 CPU 不存在。";

        string expected = Path.GetFullPath(Path.Combine(gameDirectory, GameResources.Executable));
        var matches = new List<Process>();
        var matchStarts = new List<DateTime>();
        bool sawAccessDenied = false;
        try
        {
            foreach (Process p in Process.GetProcessesByName(GameResources.ProcessName))
            {
                try
                {
                    var info = ProcessInspector.Read(p.Id);
                    if (info.Running && string.Equals(Path.GetFullPath(info.Path), expected, StringComparison.OrdinalIgnoreCase))
                    {
                        matches.Add(p);
                        matchStarts.Add(info.StartedUtc);
                    }
                    else
                        p.Dispose();
                }
                catch (Win32Exception ex)
                {
                    if (ex.NativeErrorCode == 5) sawAccessDenied = true;
                    p.Dispose();
                }
                catch (InvalidOperationException)
                {
                    p.Dispose();
                }
                catch (ArgumentException)
                {
                    p.Dispose();
                }
            }

            if (matches.Count == 0)
            {
                if (sawAccessDenied)
                {
                    FlushPendingRestores(false);
                    return IsElevated()
                        ? "无法读取游戏进程（被反作弊/系统拦截），预读仍可用。"
                        : "无法读取游戏进程权限，请以管理员身份运行。";
                }
                ResetIfActiveSession();
                return "等待游戏对局启动。";
            }
            if (matches.Count != 1)
            {
                FlushPendingRestores(false);
                return "线程绑定未执行：找到多个对局进程。";
            }

            Process game = matches[0];
            DateTime startUtc = matchStarts[0];
            if (ModifiedAfterStart(File.GetLastWriteTimeUtc(expected), startUtc))
                return "游戏程序在进程启动后变化，请重新进入对局。";

            ulong allowed;
            ulong requested = 1UL << cpu;
            if (TryGetProcessAffinityMask(game.Id, out allowed) && (allowed & requested) == 0)
                return "线程绑定未执行：CPU " + cpu + " 不在游戏进程允许范围内。";

            string version = FileVersionInfo.GetVersionInfo(expected).FileVersion ?? "";
            string processKey = game.Id + ":" + startUtc.Ticks;

            CancellationTokenSource staleCts = null;
            CancellationTokenSource staleReverifyCts = null;
            CancellationTokenSource staleUpgradeCts = null;
            bool switchedProcess = false;
            bool duePendingRestores = false;
            long currentGeneration;
            long currentTargetEpoch;
            bool forceActive;
            bool currentCachedRvaBlocked;
            bool currentIgnoreBuiltIn;
            string currentApplied;
            bool currentAppliedPriorityFailed;
            DateTime currentPriorityRetryUntil;
            int currentDirectTid;
            long currentDirectCreationTime;
            string currentDirectReason;
            DateTime currentDirectLastVerifyUtc;
            bool currentDirectVerifyInFlight;
            string currentDeniedKey;
            string currentDeniedStatus;
            DateTime currentDeniedUntil;
            string currentLastCalibDenied;
            string currentMismatch;
            int currentMismatchEntryTid;
            long currentMismatchEntryCreationTime;
            int currentRetries;
            DateTime currentNextRetry;
            bool currentUpgradeAttempted;
            bool currentUpgradeInFlight;
            bool workerBusy;

            lock (StateLock)
            {
                if (activeProcessKey != processKey)
                {
                    calibGeneration++;
                    targetEpoch++;
                    staleCts = calibCts;
                    calibCts = null;
                    calibTask = null;
                    activeCalibId = 0;
                    staleReverifyCts = reverifyCts;
                    reverifyCts = null;
                    reverifyTask = null;
                    activeReverifyId = 0;
                    staleUpgradeCts = upgradeCts;
                    upgradeCts = null;
                    upgradeTask = null;
                    activeUpgradeId = 0;
                    MarkAllThreadsForRestoreLocked(true);
                    ResetSessionFieldsLocked();
                    activeProcessKey = processKey;
                    switchedProcess = true;
                }
                duePendingRestores = HasDuePendingRestoresLocked(DateTime.UtcNow);
                currentGeneration = calibGeneration;
                currentTargetEpoch = targetEpoch;
                forceActive = forceRecalibrateActive;
                currentCachedRvaBlocked = DateTime.UtcNow < cachedRvaBlockedUntilUtc;
                currentIgnoreBuiltIn = ignoreBuiltInSeedsForSession;
                currentApplied = appliedKey;
                currentAppliedPriorityFailed = appliedPriorityFailed;
                currentPriorityRetryUntil = priorityRetryUntilUtc;
                currentDirectTid = directEtwTid;
                currentDirectCreationTime = directEtwCreationTime;
                currentDirectReason = directEtwReason;
                currentDirectLastVerifyUtc = directEtwLastVerifyUtc;
                currentDirectVerifyInFlight = activeReverifyId != 0;
                currentDeniedKey = deniedBindKey;
                currentDeniedStatus = deniedBindStatus;
                currentDeniedUntil = deniedBindUntilUtc;
                currentLastCalibDenied = lastCalibrationDeniedStatus;
                currentMismatch = mismatchMessage;
                currentMismatchEntryTid = mismatchEntryTid;
                currentMismatchEntryCreationTime = mismatchEntryCreationTime;
                currentRetries = retryCount;
                currentNextRetry = nextRetryUtc;
                currentUpgradeAttempted = etwUpgradeAttempted;
                currentUpgradeInFlight = activeUpgradeId != 0;
                workerBusy = calibTask != null && !calibTask.IsCompleted;
            }
            CancelQuietly(staleCts);
            CancelQuietly(staleReverifyCts);
            CancelQuietly(staleUpgradeCts);
            if (switchedProcess || duePendingRestores)
                FlushPendingRestores(switchedProcess);

            string sha256;
            if (!VerifiedBuildStore.TryGetCachedSha256(expected, out sha256))
            {
                if (!workerBusy)
                    StartCalibrationWorker(processKey, game.Id, startUtc, expected, gameDirectory, version, forceActive || currentCachedRvaBlocked || currentIgnoreBuiltIn);
                lock (StateLock)
                {
                    return string.IsNullOrEmpty(liveStatus) ? "正在读取游戏版本指纹…" : liveStatus;
                }
            }

            if (!forceActive && currentDirectTid != 0)
            {
                string bindKey = processKey + ":" + cpu + ":" + (boostPriority ? "1" : "0") + ":etw-direct:" + currentDirectTid + ":" + currentDirectCreationTime;
                if (currentDeniedKey == bindKey && DateTime.UtcNow < currentDeniedUntil)
                {
                    MaybeScheduleDirectEtwReverify(processKey, currentGeneration, game.Id, startUtc, currentDirectTid, currentDirectCreationTime,
                        currentDirectVerifyInFlight, workerBusy, currentDirectLastVerifyUtc);
                    return currentDeniedStatus;
                }

                long liveCreation;
                bool liveAlive;
                bool liveDenied;
                if (!TryQueryThreadIdentity(game.Id, currentDirectTid, out liveCreation, out liveAlive, out liveDenied))
                {
                    if (liveDenied)
                    {
                        string deniedStatus = FormatAccessDeniedStatus("OpenThread");
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey && calibGeneration == currentGeneration)
                                RecordDeniedBindLocked(bindKey, deniedStatus);
                        }
                        MaybeScheduleDirectEtwReverify(processKey, currentGeneration, game.Id, startUtc, currentDirectTid, currentDirectCreationTime,
                            currentDirectVerifyInFlight, workerBusy, currentDirectLastVerifyUtc);
                        return deniedStatus;
                    }
                    liveAlive = false;
                }

                if (!liveAlive || liveCreation != currentDirectCreationTime)
                {
                    bool clearedDirect = false;
                    lock (StateLock)
                    {
                        if (activeProcessKey == processKey &&
                            calibGeneration == currentGeneration &&
                            targetEpoch == currentTargetEpoch &&
                            directEtwTid == currentDirectTid &&
                            directEtwCreationTime == currentDirectCreationTime)
                        {
                            targetEpoch++;
                            MarkProcessThreadsForRestoreLocked(game.Id, 0, 0, true);
                            directEtwTid = 0;
                            directEtwCreationTime = 0;
                            directEtwReason = "";
                            directEtwLastVerifyUtc = DateTime.MinValue;
                            cachedRvaBlockedUntilUtc = DateTime.MinValue;
                            appliedKey = "";
                            appliedPriorityFailed = false;
                            priorityRetryUntilUtc = DateTime.MinValue;
                            retryCount = 0;
                            nextRetryUtc = DateTime.MinValue;
                            ClearDeniedBindLocked();
                            clearedDirect = true;
                        }
                    }
                    FlushPendingRestores(true);
                    if (!clearedDirect)
                        return "正在切换至新出帧线程…";
                    currentTargetEpoch++;
                    currentDirectTid = 0;
                    currentDirectCreationTime = 0;
                    currentCachedRvaBlocked = false;
                    currentRetries = 0;
                    currentNextRetry = DateTime.MinValue;
                }
                else
                {
                    bool ok = (currentApplied == bindKey) &&
                        (!currentAppliedPriorityFailed || DateTime.UtcNow < currentPriorityRetryUntil);
                    bool prioFailedNow = currentAppliedPriorityFailed;
                    if (!ok)
                    {
                        string denyStage = null;
                        bool staleTarget = false;
#if TEST
                        Action preLockHook = OnBeforeBindInsideMutationLock;
                        if (preLockHook != null) preLockHook();
#endif
                        lock (ThreadMutationLock)
                        {
                            lock (StateLock)
                            {
                                staleTarget = activeProcessKey != processKey ||
                                    calibGeneration != currentGeneration ||
                                    targetEpoch != currentTargetEpoch ||
                                    forceRecalibrateActive ||
                                    directEtwTid != currentDirectTid ||
                                    directEtwCreationTime != currentDirectCreationTime;
                            }
                            if (!staleTarget)
                            {
                                bool hasExistingPrioMod;
                                int restoreTargetPrio;
                                GetExistingPriorityBaseline(game.Id, currentDirectTid, currentDirectCreationTime, out hasExistingPrioMod, out restoreTargetPrio);

                                ulong prevMask;
                                int origPrio;
                                int appliedPrioOut;
                                bool prioModifiedThisCall;
                                bool prioResetDone;
                                ok = BindAndPrioritizeThreadCore(
                                    game.Id,
                                    currentDirectTid,
                                    0,
                                    currentDirectCreationTime,
                                    cpu,
                                    boostPriority,
                                    hasExistingPrioMod,
                                    restoreTargetPrio,
                                    out prevMask,
                                    out origPrio,
                                    out appliedPrioOut,
                                    out prioModifiedThisCall,
                                    out prioResetDone,
                                    out prioFailedNow,
                                    out denyStage);

                                if (ok)
                                {
#if TEST
                                    Action afterBindHook = OnAfterBindBeforeCommit;
                                    if (afterBindHook != null) afterBindHook();
#endif
                                    bool committed = CommitBoundThread(processKey, currentGeneration, currentTargetEpoch, game.Id, startUtc.Ticks, currentDirectTid, currentDirectCreationTime,
                                        cpu, boostPriority, bindKey, prevMask, origPrio, appliedPrioOut, prioModifiedThisCall, prioResetDone, prioFailedNow);
                                    FlushPendingRestoresUnlocked(true);
                                    if (!committed) staleTarget = true;
                                }
                            }
                        }

                        if (staleTarget)
                        {
                            return "正在重新确认出帧线程…";
                        }
                        if (!ok && !string.IsNullOrEmpty(denyStage))
                        {
                            string deniedStatus = FormatAccessDeniedStatus(denyStage);
                            lock (StateLock)
                            {
                                if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == currentTargetEpoch)
                                    RecordDeniedBindLocked(bindKey, deniedStatus);
                            }
                            MaybeScheduleDirectEtwReverify(processKey, currentGeneration, game.Id, startUtc, currentDirectTid, currentDirectCreationTime,
                                currentDirectVerifyInFlight, workerBusy, currentDirectLastVerifyUtc);
                            return deniedStatus;
                        }
                        if (!ok)
                        {
                            bool clearedDirect = false;
                            lock (StateLock)
                            {
                                if (activeProcessKey == processKey &&
                                    calibGeneration == currentGeneration &&
                                    targetEpoch == currentTargetEpoch &&
                                    directEtwTid == currentDirectTid &&
                                    directEtwCreationTime == currentDirectCreationTime)
                                {
                                    targetEpoch++;
                                    MarkProcessThreadsForRestoreLocked(game.Id, 0, 0, true);
                                    directEtwTid = 0;
                                    directEtwCreationTime = 0;
                                    directEtwReason = "";
                                    directEtwLastVerifyUtc = DateTime.MinValue;
                                    cachedRvaBlockedUntilUtc = DateTime.MinValue;
                                    appliedKey = "";
                                    appliedPriorityFailed = false;
                                    priorityRetryUntilUtc = DateTime.MinValue;
                                    retryCount = 0;
                                    nextRetryUtc = DateTime.MinValue;
                                    ClearDeniedBindLocked();
                                    clearedDirect = true;
                                }
                            }
                            FlushPendingRestores(true);
                            if (!clearedDirect)
                                return "正在切换至新出帧线程…";
                            currentTargetEpoch++;
                            currentCachedRvaBlocked = false;
                            currentRetries = 0;
                            currentNextRetry = DateTime.MinValue;
                        }
                    }
                    if (ok)
                    {
                        MaybeScheduleDirectEtwReverify(processKey, currentGeneration, game.Id, startUtc, currentDirectTid, currentDirectCreationTime,
                            currentDirectVerifyInFlight, workerBusy, currentDirectLastVerifyUtc);
                        string reason = string.IsNullOrEmpty(currentDirectReason) ? "启动地址非唯一，下局自动重新定位" : currentDirectReason;
                        return "已通过 ETW 实时绑定出帧线程 " + currentDirectTid + " 至 CPU " + cpu +
                            "（" + reason + BoostSuffix(boostPriority, prioFailedNow) + "）。";
                    }
                }
            }

            bool skippedInvalidatedCache = false;
            if (!forceActive && !currentCachedRvaBlocked && !workerBusy)
            {
                VerifiedBuildRecord record = TryLoadBuildRecord(sha256, version, currentIgnoreBuiltIn);
                string recordKey = BuildRecordKey(record);
                string recordRvaKey = BuildRvaKey(record);
                if (record != null && IsRecordBypassed(processKey, currentGeneration, record))
                {
                    record = null;
                    skippedInvalidatedCache = true;
                }

                if (record != null)
                {
                    string cachedScopeKey = processKey + ":" + cpu + ":" + (boostPriority ? "1" : "0") + ":cached:" + recordKey;
                    if (currentDeniedKey == cachedScopeKey && DateTime.UtcNow < currentDeniedUntil)
                        return currentDeniedStatus;

                    bool modDenied;
                    long modBase = FindModuleBase(game, record.ModuleName, out modDenied);
                    if (modDenied)
                    {
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == currentTargetEpoch)
                                cachedRvaBlockedUntilUtc = DateTime.UtcNow.AddMilliseconds(CachedRvaBlockTtlMs);
                        }
                        currentCachedRvaBlocked = true;
                    }
                    else if (modBase == 0)
                    {
                        if (!HandleMissingCachedTarget(processKey, currentGeneration, currentTargetEpoch, game.Id, startUtc, gameDirectory, recordKey))
                            return "等待游戏模块 " + record.ModuleName + " 加载…";
                        currentTargetEpoch++;
                        skippedInvalidatedCache = true;
                        currentRetries = 0;
                        currentNextRetry = DateTime.MinValue;
                    }
                    else
                    {
                        long targetAddress = modBase + record.StartRva;
                        var candidateIds = new List<int>();
                        var candidateCreations = new List<long>();
                        int denied = 0;
                        int unknownAlive = 0;
                        try
                        {
                            foreach (ProcessThread item in game.Threads)
                            {
                                using (item)
                                {
                                    long addr;
                                    long tCreation;
                                    ThreadStartQueryStatus qs = QueryThreadStartAddress(game.Id, item.Id, out addr, out tCreation);
                                    if (qs == ThreadStartQueryStatus.Resolved)
                                    {
                                        if (addr == targetAddress && tCreation > 0)
                                        {
                                            candidateIds.Add(item.Id);
                                            candidateCreations.Add(tCreation);
                                        }
                                    }
                                    else if (qs == ThreadStartQueryStatus.AccessDenied)
                                    {
                                        denied++;
                                    }
                                    else if (qs == ThreadStartQueryStatus.UnknownAlive)
                                    {
                                        unknownAlive++;
                                    }
                                }
                            }
                        }
                        catch (InvalidOperationException)
                        {
                            ResetIfActiveSession();
                            return "等待游戏对局启动。";
                        }
                        catch (ArgumentException)
                        {
                            ResetIfActiveSession();
                            return "等待游戏对局启动。";
                        }
                        catch (Win32Exception ex)
                        {
                            if (ex.NativeErrorCode != 5)
                            {
                                ResetIfActiveSession();
                                return "等待游戏对局启动。";
                            }
                            denied++;
                        }

                        if (denied > 0 || unknownAlive > 0)
                        {
                            if (IsElevated() || HasEtwOverride() || denied == 0)
                            {
                                lock (StateLock)
                                {
                                    if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == currentTargetEpoch)
                                    {
                                        targetEpoch++;
                                        MarkProcessThreadsForRestoreLocked(game.Id, 0, 0, true);
                                        appliedKey = "";
                                        appliedPriorityFailed = false;
                                        priorityRetryUntilUtc = DateTime.MinValue;
                                        cachedRvaBlockedUntilUtc = DateTime.UtcNow.AddMilliseconds(CachedRvaBlockTtlMs);
                                    }
                                }
                                FlushPendingRestores(true);
                                currentTargetEpoch++;
                                currentCachedRvaBlocked = true;
                            }
                            else
                            {
                                string deniedMsg = candidateIds.Count == 1
                                    ? "未找到唯一目标线程；部分线程无法读取，请以管理员身份运行。"
                                    : "未找到目标线程；部分线程无法读取，请以管理员身份运行。";
                                lock (StateLock)
                                {
                                    if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == currentTargetEpoch)
                                    {
                                        targetEpoch++;
                                        MarkProcessThreadsForRestoreLocked(game.Id, 0, 0, true);
                                        appliedKey = "";
                                        appliedPriorityFailed = false;
                                        priorityRetryUntilUtc = DateTime.MinValue;
                                        RecordDeniedBindLocked(cachedScopeKey, deniedMsg);
                                    }
                                }
                                FlushPendingRestores(true);
                                return deniedMsg;
                            }
                        }
                        else if (candidateIds.Count == 0)
                        {
                            if (!HandleMissingCachedTarget(processKey, currentGeneration, currentTargetEpoch, game.Id, startUtc, gameDirectory, recordKey))
                                return "等待出帧线程出现。";
                            currentTargetEpoch++;
                            skippedInvalidatedCache = true;
                            currentRetries = 0;
                            currentNextRetry = DateTime.MinValue;
                        }
                        else if (candidateIds.Count > 1)
                        {
                            lock (StateLock)
                            {
                                if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == currentTargetEpoch)
                                {
                                    targetEpoch++;
                                    MarkProcessThreadsForRestoreLocked(game.Id, 0, 0, true);
                                    appliedKey = "";
                                    appliedPriorityFailed = false;
                                    priorityRetryUntilUtc = DateTime.MinValue;
                                    invalidatedRecordKeys.Add(recordKey);
                                    zeroCandidateRecordKey = "";
                                    zeroCandidateReadySinceUtc = DateTime.MinValue;
                                    retryCount = 0;
                                    nextRetryUtc = DateTime.MinValue;
                                }
                            }
                            FlushPendingRestores(true);
                            currentTargetEpoch++;
                            skippedInvalidatedCache = true;
                            currentRetries = 0;
                            currentNextRetry = DateTime.MinValue;
                        }
                        else
                        {
                            int tid = candidateIds[0];
                            long tidCreation = candidateCreations[0];
                            string bindKey = processKey + ":" + cpu + ":" + (boostPriority ? "1" : "0") + ":" + record.Source + ":" + tid + ":" + tidCreation;
                            bool prioFailedNow = currentAppliedPriorityFailed;

                            lock (StateLock)
                            {
                                if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == currentTargetEpoch && zeroCandidateRecordKey == recordKey)
                                {
                                    zeroCandidateRecordKey = "";
                                    zeroCandidateReadySinceUtc = DateTime.MinValue;
                                }
                            }

                            bool alreadyApplied = (currentApplied == bindKey) &&
                                (!currentAppliedPriorityFailed || DateTime.UtcNow < currentPriorityRetryUntil);

                            if (!alreadyApplied)
                            {
                                bool boundOk = false;
                                string denyStage = null;
                                bool staleTarget = false;
#if TEST
                                Action preLockHook = OnBeforeBindInsideMutationLock;
                                if (preLockHook != null) preLockHook();
#endif
                                lock (ThreadMutationLock)
                                {
                                    lock (StateLock)
                                    {
                                        bool workerNow = calibTask != null && !calibTask.IsCompleted;
                                        staleTarget = activeProcessKey != processKey ||
                                            calibGeneration != currentGeneration ||
                                            targetEpoch != currentTargetEpoch ||
                                            forceRecalibrateActive ||
                                            directEtwTid != 0 ||
                                            workerNow ||
                                            invalidatedRecordKeys.Contains(recordKey) ||
                                            etwNegatedRvaKeys.Contains(recordRvaKey) ||
                                            (!string.IsNullOrEmpty(mismatchRvaKey) && string.Equals(mismatchRvaKey, recordRvaKey, StringComparison.OrdinalIgnoreCase));
                                    }
                                    if (!staleTarget)
                                    {
                                        bool hasExistingPrioMod;
                                        int restoreTargetPrio;
                                        GetExistingPriorityBaseline(game.Id, tid, tidCreation, out hasExistingPrioMod, out restoreTargetPrio);

                                        ulong prevMask;
                                        int origPrio;
                                        int appliedPrioOut;
                                        bool prioModifiedThisCall;
                                        bool prioResetDone;
                                        boundOk = BindAndPrioritizeThreadCore(
                                            game.Id,
                                            tid,
                                            targetAddress,
                                            tidCreation,
                                            cpu,
                                            boostPriority,
                                            hasExistingPrioMod,
                                            restoreTargetPrio,
                                            out prevMask,
                                            out origPrio,
                                            out appliedPrioOut,
                                            out prioModifiedThisCall,
                                            out prioResetDone,
                                            out prioFailedNow,
                                            out denyStage);

                                        if (boundOk)
                                        {
#if TEST
                                            Action afterBindHook = OnAfterBindBeforeCommit;
                                            if (afterBindHook != null) afterBindHook();
#endif
                                            bool committed = CommitBoundThread(processKey, currentGeneration, currentTargetEpoch, game.Id, startUtc.Ticks, tid, tidCreation,
                                                cpu, boostPriority, bindKey, prevMask, origPrio, appliedPrioOut, prioModifiedThisCall, prioResetDone, prioFailedNow);
                                            FlushPendingRestoresUnlocked(true);
                                            if (!committed) staleTarget = true;
                                        }
                                    }
                                }

                                if (staleTarget)
                                    return "正在重新确认出帧线程…";

                                if (!boundOk)
                                {
                                    if (!string.IsNullOrEmpty(denyStage))
                                    {
                                        string deniedStatus = FormatAccessDeniedStatus(denyStage);
                                        lock (StateLock)
                                        {
                                            if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == currentTargetEpoch)
                                                RecordDeniedBindLocked(cachedScopeKey, deniedStatus);
                                        }
                                        return deniedStatus;
                                    }
                                    return "线程状态已变化，等待重新确认。";
                                }
                            }

                            if (string.Equals(record.Source, "behavior", StringComparison.OrdinalIgnoreCase) &&
                                !currentUpgradeAttempted &&
                                !currentUpgradeInFlight &&
                                !workerBusy &&
                                (IsElevated() || HasEtwOverride()))
                            {
                                StartSilentEtwUpgrade(processKey, currentGeneration, game.Id, startUtc, gameDirectory, version, sha256, record.Clone());
                            }

                            return FormatBoundStatus(tid, cpu, record.Source, boostPriority, prioFailedNow);
                        }
                    }
                }
            }

            if (!string.IsNullOrEmpty(currentMismatch))
            {
                bool staleMismatch = false;
                if (currentMismatchEntryTid != 0 && currentMismatchEntryCreationTime > 0)
                {
                    long liveMismatchCreation;
                    ThreadIdentityQueryStatus mismatchStatus = TryQueryThreadIdentityStatus(game.Id, currentMismatchEntryTid, out liveMismatchCreation);
                    if (mismatchStatus == ThreadIdentityQueryStatus.ConfirmedExitedOrOtherPid ||
                        (mismatchStatus == ThreadIdentityQueryStatus.Alive && liveMismatchCreation != currentMismatchEntryCreationTime))
                    {
                        staleMismatch = true;
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey &&
                                calibGeneration == currentGeneration &&
                                targetEpoch == currentTargetEpoch &&
                                mismatchEntryTid == currentMismatchEntryTid &&
                                mismatchEntryCreationTime == currentMismatchEntryCreationTime)
                            {
                                targetEpoch++;
                                mismatchMessage = null;
                                mismatchEntryTid = 0;
                                mismatchEntryCreationTime = 0;
                                mismatchRvaKey = "";
                                retryCount = 0;
                                nextRetryUtc = DateTime.MinValue;
                            }
                        }
                        currentTargetEpoch++;
                        currentMismatch = null;
                        currentRetries = 0;
                        currentNextRetry = DateTime.MinValue;
                    }
                }
                if (!staleMismatch)
                    return currentMismatch;
            }

            if (!workerBusy)
            {
                if (currentRetries >= MaxRetries)
                {
                    return !string.IsNullOrEmpty(currentLastCalibDenied)
                        ? currentLastCalibDenied
                        : "自动标定未确认稳定渲染线程，可点击「重新标定」重试。";
                }
                if (DateTime.UtcNow >= currentNextRetry)
                {
                    bool skipCache = forceActive || currentCachedRvaBlocked || skippedInvalidatedCache || currentIgnoreBuiltIn;
                    StartCalibrationWorker(processKey, game.Id, startUtc, expected, gameDirectory, version, skipCache);
                }
            }

            lock (StateLock)
            {
                if (!string.IsNullOrEmpty(liveStatus)) return liveStatus;
            }
            string verLabel = string.IsNullOrEmpty(version) ? "未知版本" : version;
            return "新版本 " + verLabel + "：准备自动标定出帧线程…";
        }
        finally
        {
            foreach (Process p in matches) p.Dispose();
        }
    }

    private static bool HandleMissingCachedTarget(
        string processKey,
        long currentGeneration,
        long expectedTargetEpoch,
        int pid,
        DateTime startUtc,
        string gameDirectory,
        string recordKey)
    {
        bool loopReady = (DateTime.UtcNow - startUtc).TotalMilliseconds >= ReadyFallbackMs ||
            BehavioralFrameVerifier.IsGameLoopReady(gameDirectory, startUtc.ToLocalTime());
        bool graceExpired = false;
        lock (StateLock)
        {
            if (activeProcessKey == processKey && calibGeneration == currentGeneration && targetEpoch == expectedTargetEpoch)
            {
                MarkProcessThreadsForRestoreLocked(pid, 0, 0, true);
                appliedKey = "";
                appliedPriorityFailed = false;
                priorityRetryUntilUtc = DateTime.MinValue;
                if (loopReady)
                {
                    if (zeroCandidateRecordKey != recordKey || zeroCandidateReadySinceUtc == DateTime.MinValue)
                    {
                        zeroCandidateRecordKey = recordKey;
                        zeroCandidateReadySinceUtc = DateTime.UtcNow;
                    }
                    if ((DateTime.UtcNow - zeroCandidateReadySinceUtc).TotalMilliseconds >= ZeroCandidateGraceMs)
                    {
                        targetEpoch++;
                        invalidatedRecordKeys.Add(recordKey);
                        zeroCandidateRecordKey = "";
                        zeroCandidateReadySinceUtc = DateTime.MinValue;
                        retryCount = 0;
                        nextRetryUtc = DateTime.MinValue;
                        graceExpired = true;
                    }
                }
            }
        }
        FlushPendingRestores(true);
        return graceExpired;
    }

    private static void ResetIfActiveSession()
    {
        CancellationTokenSource oldCts = null;
        CancellationTokenSource oldReverifyCts = null;
        CancellationTokenSource oldUpgradeCts = null;
        bool hadSessionOrPending = false;
        lock (StateLock)
        {
            if (activeProcessKey != "")
            {
                calibGeneration++;
                targetEpoch++;
                oldCts = calibCts;
                calibCts = null;
                calibTask = null;
                activeCalibId = 0;
                oldReverifyCts = reverifyCts;
                reverifyCts = null;
                reverifyTask = null;
                activeReverifyId = 0;
                oldUpgradeCts = upgradeCts;
                upgradeCts = null;
                upgradeTask = null;
                activeUpgradeId = 0;
                MarkAllThreadsForRestoreLocked(true);
                ResetSessionFieldsLocked();
                activeProcessKey = "";
                hadSessionOrPending = true;
            }
            else if (HasDuePendingRestoresLocked(DateTime.UtcNow))
            {
                hadSessionOrPending = true;
            }
        }
        CancelQuietly(oldCts);
        CancelQuietly(oldReverifyCts);
        CancelQuietly(oldUpgradeCts);
        if (hadSessionOrPending) FlushPendingRestores(false);
    }

    private static void ResetSessionFieldsLocked()
    {
        appliedKey = "";
        appliedPriorityFailed = false;
        priorityRetryUntilUtc = DateTime.MinValue;
        directEtwTid = 0;
        directEtwCreationTime = 0;
        directEtwReason = "";
        directEtwLastVerifyUtc = DateTime.MinValue;
        cachedRvaBlockedUntilUtc = DateTime.MinValue;
        invalidatedRecordKeys.Clear();
        etwNegatedRvaKeys.Clear();
        ignoreBuiltInSeedsForSession = false;
        zeroCandidateRecordKey = "";
        zeroCandidateReadySinceUtc = DateTime.MinValue;
        ClearDeniedBindLocked();
        lastCalibrationDeniedStatus = "";
        mismatchMessage = null;
        mismatchEntryTid = 0;
        mismatchEntryCreationTime = 0;
        mismatchRvaKey = "";
        retryCount = 0;
        nextRetryUtc = DateTime.MinValue;
        etwUpgradeAttempted = false;
        forceRecalibrateActive = false;
        liveStatus = "";
    }

    private static string BuildThreadKey(int pid, int tid, long creationTime)
    {
        return pid.ToString(CultureInfo.InvariantCulture) + ":" +
               tid.ToString(CultureInfo.InvariantCulture) + ":" +
               creationTime.ToString(CultureInfo.InvariantCulture);
    }

    private static string BuildRecordKey(VerifiedBuildRecord record)
    {
        if (record == null) return "";
        return (record.Sha256 ?? "").ToUpperInvariant() + "|" +
               (record.ModuleName ?? "").ToUpperInvariant() + "|" +
               record.StartRva.ToString(CultureInfo.InvariantCulture) + "|" +
               (record.Source ?? "").ToLowerInvariant();
    }

    private static string BuildRvaKey(string sha256, string moduleName, long startRva)
    {
        return (sha256 ?? "").ToUpperInvariant() + "|" +
               (moduleName ?? "").ToUpperInvariant() + "|" +
               startRva.ToString(CultureInfo.InvariantCulture);
    }

    private static string BuildRvaKey(VerifiedBuildRecord record)
    {
        if (record == null) return "";
        return BuildRvaKey(record.Sha256, record.ModuleName, record.StartRva);
    }

    private static bool IsRecordBypassed(string processKey, long generation, VerifiedBuildRecord record)
    {
        if (record == null) return false;
        string recordKey = BuildRecordKey(record);
        string rvaKey = BuildRvaKey(record);
        lock (StateLock)
        {
            if (activeProcessKey != processKey || calibGeneration != generation) return false;
            return invalidatedRecordKeys.Contains(recordKey) ||
                   etwNegatedRvaKeys.Contains(rvaKey) ||
                   (!string.IsNullOrEmpty(mismatchRvaKey) && string.Equals(mismatchRvaKey, rvaKey, StringComparison.OrdinalIgnoreCase));
        }
    }

    private static bool IsRvaEtwNegated(string processKey, long generation, string rvaKey)
    {
        if (string.IsNullOrEmpty(rvaKey)) return false;
        lock (StateLock)
        {
            return activeProcessKey == processKey &&
                   calibGeneration == generation &&
                   etwNegatedRvaKeys.Contains(rvaKey);
        }
    }

    private static VerifiedBuildRecord TryLoadBuildRecord(string sha256, string version, bool ignoreBuiltInSeeds)
    {
        lock (StoreOpLock)
        {
            return new VerifiedBuildStore(StorePath).TryGet(sha256, version, ignoreBuiltInSeeds);
        }
    }

    private static bool TrySaveBuildRecordIfCurrent(
        string processKey,
        long generation,
        int pid,
        DateTime expectedStartUtc,
        CancellationToken cancel,
        VerifiedBuildRecord record,
        string rejectIfEtwNegatedRvaKey)
    {
        lock (StoreOpLock)
        {
            if (!IsTargetProcessAlive(pid, expectedStartUtc))
                return false;
            lock (StateLock)
            {
                if (!IsCurrentGenerationLocked(processKey, generation, cancel))
                    return false;
                if (!string.IsNullOrEmpty(rejectIfEtwNegatedRvaKey) &&
                    etwNegatedRvaKeys.Contains(rejectIfEtwNegatedRvaKey))
                    return false;
            }
            new VerifiedBuildStore(StorePath).Save(record);
            return true;
        }
    }

    private static void TryRemoveNegatedBehaviorRecordIfCurrent(
        string processKey,
        long generation,
        int pid,
        DateTime expectedStartUtc,
        CancellationToken cancel,
        VerifiedBuildRecord negatedRecord)
    {
        if (negatedRecord == null ||
            negatedRecord.IsBuiltInSeed ||
            !string.Equals(negatedRecord.Source, "behavior", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }
        string negatedKey = BuildRecordKey(negatedRecord);
        try
        {
            lock (StoreOpLock)
            {
                if (!IsTargetProcessAlive(pid, expectedStartUtc))
                    return;
                lock (StateLock)
                {
                    if (!IsCurrentGenerationLocked(processKey, generation, cancel))
                        return;
                }
                var store = new VerifiedBuildStore(StorePath);
                VerifiedBuildRecord current = store.TryGet(negatedRecord.Sha256, negatedRecord.Version, true);
                if (current != null && BuildRecordKey(current) == negatedKey)
                    store.RemoveBySha256(negatedRecord.Sha256);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void MarkAllThreadsForRestoreLocked(bool resetBackoff)
    {
        foreach (BoundThreadRecord r in sessionThreads.Values)
        {
            r.NeedsRestore = true;
            if (resetBackoff) r.NextRestoreAttemptUtc = DateTime.MinValue;
        }
    }

    private static void MarkProcessThreadsForRestoreLocked(int pid, int keepTid, long keepCreationTime, bool resetBackoff)
    {
        foreach (BoundThreadRecord r in sessionThreads.Values)
        {
            if (r.Pid != pid) continue;
            if (keepTid != 0 && r.Tid == keepTid && r.CreationTime == keepCreationTime) continue;
            if (!r.NeedsRestore || resetBackoff)
                r.NextRestoreAttemptUtc = DateTime.MinValue;
            r.NeedsRestore = true;
        }
    }

    private static bool HasDuePendingRestoresLocked(DateTime nowUtc)
    {
        foreach (BoundThreadRecord r in sessionThreads.Values)
        {
            if (r.NeedsRestore && nowUtc >= r.NextRestoreAttemptUtc)
                return true;
        }
        return false;
    }

    private static void GetExistingPriorityBaseline(
        int pid,
        int tid,
        long creationTime,
        out bool hasExistingPriorityMod,
        out int restoreTargetPriority)
    {
        hasExistingPriorityMod = false;
        restoreTargetPriority = ThreadPriorityNormal;
        string key = BuildThreadKey(pid, tid, creationTime);
        lock (StateLock)
        {
            BoundThreadRecord existing;
            if (sessionThreads.TryGetValue(key, out existing))
            {
                hasExistingPriorityMod = existing.PriorityModified;
                restoreTargetPriority = existing.OriginalPriority;
            }
        }
    }

    private static void ClearDeniedBindLocked()
    {
        deniedBindKey = "";
        deniedBindStatus = "";
        deniedBindUntilUtc = DateTime.MinValue;
    }

    private static void RecordDeniedBindLocked(string key, string status)
    {
        deniedBindKey = key;
        deniedBindStatus = status;
        deniedBindUntilUtc = DateTime.UtcNow.AddMilliseconds(DeniedRetryBackoffMs);
    }

    private static void CancelQuietly(CancellationTokenSource cts)
    {
        if (cts != null)
        {
            try { cts.Cancel(); }
            catch (ObjectDisposedException) { }
        }
    }

    private static bool IsCurrentGenerationLocked(string processKey, long generation, CancellationToken cancel)
    {
        return activeProcessKey == processKey && calibGeneration == generation && !cancel.IsCancellationRequested;
    }

    private static bool IsCurrentGeneration(string processKey, long generation)
    {
        lock (StateLock)
        {
            return activeProcessKey == processKey && calibGeneration == generation;
        }
    }

    private static bool HasEtwOverride()
    {
#if TEST
        return EtwCaptureOverride != null;
#else
        return false;
#endif
    }

    private static void MaybeScheduleDirectEtwReverify(
        string processKey,
        long generation,
        int pid,
        DateTime startUtc,
        int boundTid,
        long boundCreationTime,
        bool verifyInFlight,
        bool workerBusy,
        DateTime lastVerifyUtc)
    {
        if (!verifyInFlight &&
            !workerBusy &&
            (DateTime.UtcNow - lastVerifyUtc).TotalMilliseconds >= DirectEtwVerifyIntervalMs &&
            (IsElevated() || HasEtwOverride()))
        {
            StartDirectEtwReverify(processKey, generation, pid, startUtc, boundTid, boundCreationTime);
        }
    }

    private static bool CommitBoundThread(
        string processKey,
        long generation,
        long expectedTargetEpoch,
        int pid,
        long processStartTicks,
        int tid,
        long creationTime,
        int cpu,
        bool boostPriority,
        string bindKey,
        ulong prevMask,
        int origPrio,
        int appliedPrioOut,
        bool prioModifiedThisCall,
        bool prioResetDone,
        bool prioFailed)
    {
        ulong appliedMask = 1UL << cpu;
        string threadKey = BuildThreadKey(pid, tid, creationTime);
        lock (StateLock)
        {
            bool currentTarget = activeProcessKey == processKey &&
                calibGeneration == generation &&
                targetEpoch == expectedTargetEpoch &&
                !forceRecalibrateActive;

            BoundThreadRecord rec;
            if (sessionThreads.TryGetValue(threadKey, out rec))
            {
                rec.BindEpoch++;
                rec.ProcessStartTicks = processStartTicks;
                rec.NeedsRestore = !currentTarget;
                rec.NextRestoreAttemptUtc = DateTime.MinValue;
                rec.AppliedAffinityMask = appliedMask;
                rec.AffinityModified = rec.AffinityModified || (prevMask != appliedMask);
                if (appliedPrioOut != ThreadPriorityErrorReturn)
                    rec.AppliedPriority = appliedPrioOut;
                if (!boostPriority && prioResetDone)
                {
                    rec.PriorityModified = false;
                    rec.OriginalPriority = ThreadPriorityErrorReturn;
                }
                else if (prioModifiedThisCall)
                {
                    if (!rec.PriorityModified && origPrio != ThreadPriorityErrorReturn)
                        rec.OriginalPriority = origPrio;
                    rec.PriorityModified = true;
                }
            }
            else
            {
                rec = new BoundThreadRecord
                {
                    Key = threadKey,
                    Pid = pid,
                    ProcessStartTicks = processStartTicks,
                    Tid = tid,
                    CreationTime = creationTime,
                    OriginalAffinityMask = prevMask,
                    OriginalPriority = prioModifiedThisCall ? origPrio : ThreadPriorityErrorReturn,
                    AppliedAffinityMask = appliedMask,
                    AppliedPriority = appliedPrioOut,
                    AffinityModified = prevMask != appliedMask,
                    PriorityModified = prioModifiedThisCall,
                    NeedsRestore = !currentTarget,
                    NextRestoreAttemptUtc = DateTime.MinValue,
                    BindEpoch = 1
                };
                sessionThreads[threadKey] = rec;
            }

            if (currentTarget)
            {
                MarkProcessThreadsForRestoreLocked(pid, tid, creationTime, true);
                appliedKey = bindKey;
                appliedPriorityFailed = prioFailed;
                priorityRetryUntilUtc = prioFailed
                    ? DateTime.UtcNow.AddMilliseconds(DeniedRetryBackoffMs)
                    : DateTime.MinValue;
                ClearDeniedBindLocked();
            }
            return currentTarget;
        }
    }

    private static void StartCalibrationWorker(
        string processKey,
        int pid,
        DateTime startUtc,
        string exePath,
        string gameDirectory,
        string version,
        bool skipCachedLookup)
    {
        var cts = new CancellationTokenSource();
        CancellationToken token = cts.Token;
        string verText = string.IsNullOrEmpty(version) ? "版本未知" : version;
        CancellationTokenSource oldCts = null;
        CancellationTokenSource oldReverifyCts = null;
        CancellationTokenSource oldUpgradeCts = null;
        long myCalibId;
        long generation;
        lock (StateLock)
        {
            if (activeProcessKey != processKey) { cts.Dispose(); return; }
            if (calibTask != null && !calibTask.IsCompleted) { cts.Dispose(); return; }
            calibGeneration++;
            generation = calibGeneration;
            myCalibId = ++calibSeq;
            activeCalibId = myCalibId;
            oldCts = calibCts;
            calibCts = cts;
            oldReverifyCts = reverifyCts;
            reverifyCts = null;
            reverifyTask = null;
            activeReverifyId = 0;
            oldUpgradeCts = upgradeCts;
            upgradeCts = null;
            upgradeTask = null;
            activeUpgradeId = 0;
            lastCalibrationDeniedStatus = "";
            liveStatus = "正在读取游戏版本指纹…";
            calibTask = Task.Run(delegate
            {
                try
                {
                    RunCalibration(processKey, generation, pid, startUtc, exePath, gameDirectory, version, verText, skipCachedLookup, token);
                }
                finally
                {
                    lock (StateLock)
                    {
                        if (activeCalibId == myCalibId)
                        {
                            activeCalibId = 0;
                            calibTask = null;
                        }
                        if (object.ReferenceEquals(calibCts, cts))
                            calibCts = null;
                    }
                    cts.Dispose();
                }
            });
        }
        CancelQuietly(oldCts);
        CancelQuietly(oldReverifyCts);
        CancelQuietly(oldUpgradeCts);
    }

    private static void RunCalibration(
        string processKey,
        long generation,
        int pid,
        DateTime startUtc,
        string exePath,
        string gameDirectory,
        string version,
        string verText,
        bool skipCachedLookup,
        CancellationToken cancel)
    {
        try
        {
            string sha256 = VerifiedBuildStore.ComputeFileSha256Cached(exePath);
            if (cancel.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

            bool ignoreBuiltInNow;
            lock (StateLock)
            {
                ignoreBuiltInNow = ignoreBuiltInSeedsForSession;
            }

            if (!skipCachedLookup)
            {
                VerifiedBuildRecord existing = TryLoadBuildRecord(sha256, version, ignoreBuiltInNow);
                if (existing != null && !IsRecordBypassed(processKey, generation, existing))
                {
                    SetLiveStatusIfActive(processKey, generation, cancel, "");
                    return;
                }
            }

            SetLiveStatusIfActive(processKey, generation, cancel, "新版本 " + verText + "：等待进入对局画面后自动标定出帧线程…");
            DateTime startLocal = startUtc.ToLocalTime();
            while (!cancel.IsCancellationRequested && IsCurrentGeneration(processKey, generation))
            {
                if (!IsTargetProcessAlive(pid, startUtc)) return;
                if (BehavioralFrameVerifier.IsGameLoopReady(gameDirectory, startLocal)) break;
                if ((DateTime.UtcNow - startUtc).TotalMilliseconds >= ReadyFallbackMs) break;
                cancel.WaitHandle.WaitOne(300);
            }
            if (cancel.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

            SetLiveStatusIfActive(processKey, generation, cancel, "新版本 " + verText + "：正在通过实时 DXGI ETW 标定出帧线程（约 3 秒）…");
            EtwCalibrationResult etwResult = CapturePresent(pid, EtwDurationMs, cancel);
            if (cancel.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

            if (etwResult.Status == EtwStatus.Succeeded && etwResult.ThreadId != 0)
            {
                long tidCreation;
                bool tidAlive;
                bool tidDenied;
                bool identityOk = TryQueryThreadIdentity(pid, etwResult.ThreadId, out tidCreation, out tidAlive, out tidDenied) && tidAlive && tidCreation > 0;
                if (identityOk && etwResult.FirstEventFileTimeUtc > 0 && tidCreation > etwResult.FirstEventFileTimeUtc)
                {
                    identityOk = false;
                    tidAlive = false;
                }

                if (!identityOk)
                {
                    if (tidDenied)
                        ScheduleDeniedRetry(processKey, generation, cancel, FormatAccessDeniedStatus("OpenThread"));
                    else
                        ScheduleRetry(processKey, generation, cancel, "出帧线程状态变化，正在重新采样定位…");
                    return;
                }

                string moduleName;
                long rva;
                bool unique;
                bool resolvedOk = TryResolveUniqueThreadStart(pid, etwResult.ThreadId, tidCreation, out moduleName, out rva, out unique);
                if (cancel.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

                if (resolvedOk && unique)
                {
                    VerifiedBuildRecord supersededStored = TryLoadBuildRecord(sha256, version, true);
                    VerifiedBuildRecord supersededWithSeed = TryLoadBuildRecord(sha256, version, false);
                    var rec = new VerifiedBuildRecord
                    {
                        Version = version,
                        Sha256 = sha256,
                        ModuleName = moduleName,
                        StartRva = rva,
                        Source = "etw",
                        VerifiedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
                    };
                    if (!TrySaveBuildRecordIfCurrent(processKey, generation, pid, startUtc, cancel, rec, null)) return;

                    string newKey = BuildRecordKey(rec);
                    string newRvaKey = BuildRvaKey(rec);
                    string s1Rva = BuildRvaKey(supersededStored);
                    string s2Rva = BuildRvaKey(supersededWithSeed);
                    lock (StateLock)
                    {
                        if (IsCurrentGenerationLocked(processKey, generation, cancel))
                        {
                            targetEpoch++;
                            MarkProcessThreadsForRestoreLocked(pid, etwResult.ThreadId, tidCreation, true);
                            if (!string.IsNullOrEmpty(s1Rva) && s1Rva != newRvaKey) etwNegatedRvaKeys.Add(s1Rva);
                            if (!string.IsNullOrEmpty(s2Rva) && s2Rva != newRvaKey) etwNegatedRvaKeys.Add(s2Rva);
                            etwNegatedRvaKeys.Remove(newRvaKey);
                            invalidatedRecordKeys.Remove(newKey);
                            cachedRvaBlockedUntilUtc = DateTime.MinValue;
                            directEtwTid = 0;
                            directEtwCreationTime = 0;
                            directEtwReason = "";
                            directEtwLastVerifyUtc = DateTime.MinValue;
                            appliedKey = "";
                            appliedPriorityFailed = false;
                            priorityRetryUntilUtc = DateTime.MinValue;
                            lastCalibrationDeniedStatus = "";
                            forceRecalibrateActive = false;
                            liveStatus = "";
                            ClearDeniedBindLocked();
                        }
                    }
                    FlushPendingRestores(true);
                }
                else
                {
                    long confirmCreation;
                    bool confirmAlive;
                    bool confirmDenied;
                    if (!TryQueryThreadIdentity(pid, etwResult.ThreadId, out confirmCreation, out confirmAlive, out confirmDenied) ||
                        !confirmAlive ||
                        confirmCreation != tidCreation)
                    {
                        if (confirmDenied)
                            ScheduleDeniedRetry(processKey, generation, cancel, FormatAccessDeniedStatus("OpenThread"));
                        else
                            ScheduleRetry(processKey, generation, cancel, "出帧线程状态变化，正在重新采样定位…");
                        return;
                    }
                    if (!IsTargetProcessAlive(pid, startUtc)) return;

                    VerifiedBuildRecord staleStored = TryLoadBuildRecord(sha256, version, true);
                    VerifiedBuildRecord staleWithSeed = TryLoadBuildRecord(sha256, version, false);
                    TryRemoveNegatedBehaviorRecordIfCurrent(processKey, generation, pid, startUtc, cancel, staleStored);
                    VerifiedBuildRecord staleAfterRemove = TryLoadBuildRecord(sha256, version, false);
                    if (cancel.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

                    lock (StateLock)
                    {
                        if (IsCurrentGenerationLocked(processKey, generation, cancel))
                        {
                            targetEpoch++;
                            MarkProcessThreadsForRestoreLocked(pid, etwResult.ThreadId, tidCreation, true);
                            AddNegatedRecordLocked(staleStored);
                            AddNegatedRecordLocked(staleWithSeed);
                            AddNegatedRecordLocked(staleAfterRemove);
                            directEtwTid = etwResult.ThreadId;
                            directEtwCreationTime = tidCreation;
                            directEtwLastVerifyUtc = DateTime.UtcNow;
                            directEtwReason = resolvedOk ? "启动地址非唯一，下局自动重新定位" : "受限句柄模式，本局实时定位";
                            appliedKey = "";
                            appliedPriorityFailed = false;
                            priorityRetryUntilUtc = DateTime.MinValue;
                            lastCalibrationDeniedStatus = "";
                            forceRecalibrateActive = false;
                            liveStatus = "";
                            ClearDeniedBindLocked();
                        }
                    }
                    FlushPendingRestores(true);
                }
                return;
            }

            string tier3Reason = etwResult.Status == EtwStatus.AccessDenied
                ? (IsElevated()
                    ? "新版本 " + verText + "：ETW 会话权限受限，正在通过三特征复核出帧线程（约 3 秒）…"
                    : "新版本 " + verText + "：未以管理员运行，正在通过三特征复核出帧线程（约 3 秒）…")
                : "新版本 " + verText + "：正在通过三特征复核出帧线程（约 3 秒）…";
            SetLiveStatusIfActive(processKey, generation, cancel, tier3Reason);

            long entryRva;
            try
            {
                entryRva = ReadEntryPointRva(exePath);
            }
            catch (Exception ex)
            {
                lock (StateLock)
                {
                    if (IsCurrentGenerationLocked(processKey, generation, cancel))
                    {
                        targetEpoch++;
                        MarkProcessThreadsForRestoreLocked(pid, 0, 0, true);
                        mismatchMessage = "未绑定：无法解析入口地址（" + ex.Message + "）。";
                        mismatchEntryTid = 0;
                        mismatchEntryCreationTime = 0;
                        mismatchRvaKey = "";
                        appliedKey = "";
                        appliedPriorityFailed = false;
                        priorityRetryUntilUtc = DateTime.MinValue;
                        forceRecalibrateActive = false;
                        liveStatus = "";
                    }
                }
                FlushPendingRestores(true);
                return;
            }

            string entryRvaKey = BuildRvaKey(sha256, GameResources.Executable, entryRva);
            if (IsRvaEtwNegated(processKey, generation, entryRvaKey))
            {
                ScheduleRetry(processKey, generation, cancel, "已排除旧入口线程，等待 ETW 重新确认出帧线程…");
                return;
            }

            int entryTid;
            long entryCreationTime;
            long entryStartAddress;
            string entryDetail;
            if (!TryFindUniqueEntryThread(pid, entryRva, out entryTid, out entryCreationTime, out entryStartAddress, out entryDetail))
            {
                if (entryDetail == "module-denied")
                {
                    ScheduleDeniedRetry(processKey, generation, cancel, FormatAccessDeniedStatus("模块读取"));
                }
                else if (entryDetail == "thread-denied")
                {
                    ScheduleDeniedRetry(processKey, generation, cancel, FormatAccessDeniedStatus("线程读取"));
                }
                else
                {
                    ScheduleRetry(processKey, generation, cancel, "新版本 " + verText + "：" + entryDetail + "，稍后自动重试…");
                }
                return;
            }

            BehaviorVerificationResult behavior = BehavioralFrameVerifier.Verify(
                pid,
                entryTid,
                entryCreationTime,
                BehaviorRounds,
                BehaviorSampleMs,
                BehaviorMinCpuMs,
                BehaviorDominanceRatio,
                MinWindowWidth,
                MinWindowHeight,
                cancel);

            if (cancel.IsCancellationRequested ||
                !IsCurrentGeneration(processKey, generation) ||
                !IsTargetProcessAlive(pid, startUtc) ||
                behavior.Status == BehaviorStatus.Cancelled ||
                behavior.Status == BehaviorStatus.ProcessExited)
                return;

            if (behavior.Status == BehaviorStatus.Verified)
            {
                if (IsRvaEtwNegated(processKey, generation, entryRvaKey))
                {
                    ScheduleRetry(processKey, generation, cancel, "已排除旧入口线程，等待 ETW 重新确认出帧线程…");
                    return;
                }

                long verifyAddr;
                long verifyCreation;
                ThreadStartQueryStatus verifyQs = QueryThreadStartAddress(pid, entryTid, out verifyAddr, out verifyCreation);
                if (verifyQs != ThreadStartQueryStatus.Resolved ||
                    verifyCreation != entryCreationTime ||
                    verifyAddr != entryStartAddress)
                {
                    if (verifyQs == ThreadStartQueryStatus.AccessDenied)
                        ScheduleDeniedRetry(processKey, generation, cancel, FormatAccessDeniedStatus("线程读取"));
                    else
                        ScheduleRetry(processKey, generation, cancel, "入口线程状态变化，正在重新标定…");
                    return;
                }

                var rec = new VerifiedBuildRecord
                {
                    Version = version,
                    Sha256 = sha256,
                    ModuleName = GameResources.Executable,
                    StartRva = entryRva,
                    Source = "behavior",
                    VerifiedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
                };
                if (!TrySaveBuildRecordIfCurrent(processKey, generation, pid, startUtc, cancel, rec, entryRvaKey)) return;

                string newKey = BuildRecordKey(rec);
                lock (StateLock)
                {
                    if (IsCurrentGenerationLocked(processKey, generation, cancel))
                    {
                        targetEpoch++;
                        MarkProcessThreadsForRestoreLocked(pid, entryTid, entryCreationTime, true);
                        invalidatedRecordKeys.Remove(newKey);
                        cachedRvaBlockedUntilUtc = DateTime.MinValue;
                        directEtwTid = 0;
                        directEtwCreationTime = 0;
                        directEtwReason = "";
                        directEtwLastVerifyUtc = DateTime.MinValue;
                        appliedKey = "";
                        appliedPriorityFailed = false;
                        priorityRetryUntilUtc = DateTime.MinValue;
                        lastCalibrationDeniedStatus = "";
                        forceRecalibrateActive = false;
                        liveStatus = "";
                        ClearDeniedBindLocked();
                    }
                }
                FlushPendingRestores(true);
            }
            else if (behavior.Status == BehaviorStatus.Mismatch)
            {
                VerifiedBuildRecord staleStored = TryLoadBuildRecord(sha256, version, true);
                if (staleStored != null && string.Equals(BuildRvaKey(staleStored), entryRvaKey, StringComparison.OrdinalIgnoreCase))
                    TryRemoveNegatedBehaviorRecordIfCurrent(processKey, generation, pid, startUtc, cancel, staleStored);
                if (cancel.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc))
                    return;

                lock (StateLock)
                {
                    if (IsCurrentGenerationLocked(processKey, generation, cancel))
                    {
                        targetEpoch++;
                        MarkProcessThreadsForRestoreLocked(pid, 0, 0, true);
                        if (staleStored != null && string.Equals(BuildRvaKey(staleStored), entryRvaKey, StringComparison.OrdinalIgnoreCase))
                            invalidatedRecordKeys.Add(BuildRecordKey(staleStored));
                        mismatchMessage = "未绑定：" + behavior.Detail + "，游戏线程架构可能已变化（" + verText + "）。";
                        mismatchEntryTid = entryTid;
                        mismatchEntryCreationTime = entryCreationTime;
                        mismatchRvaKey = entryRvaKey;
                        appliedKey = "";
                        appliedPriorityFailed = false;
                        priorityRetryUntilUtc = DateTime.MinValue;
                        forceRecalibrateActive = false;
                        liveStatus = "";
                    }
                }
                FlushPendingRestores(true);
            }
            else if (behavior.Status == BehaviorStatus.AccessDenied)
            {
                string msg = IsElevated()
                    ? FormatAccessDeniedStatus("线程时间读取")
                    : "未完成三特征复核：无法读取游戏线程时间，请尝试管理员运行。";
                ScheduleDeniedRetry(processKey, generation, cancel, msg);
            }
            else
            {
                ScheduleRetry(processKey, generation, cancel, "新版本 " + verText + "：未检测到活跃渲染画面，将在几秒后自动重试标定…");
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            ScheduleRetry(processKey, generation, cancel, "自动标定异常（" + ex.Message + "），稍后重试…");
        }
    }

    private static void AddNegatedRecordLocked(VerifiedBuildRecord rec)
    {
        if (rec == null) return;
        string rk = BuildRecordKey(rec);
        string rvaKey = BuildRvaKey(rec);
        if (!string.IsNullOrEmpty(rk)) invalidatedRecordKeys.Add(rk);
        if (!string.IsNullOrEmpty(rvaKey)) etwNegatedRvaKeys.Add(rvaKey);
    }

    private static void StartDirectEtwReverify(
        string processKey,
        long generation,
        int pid,
        DateTime startUtc,
        int boundTid,
        long boundCreationTime)
    {
        CancellationTokenSource cts = new CancellationTokenSource();
        CancellationToken token = cts.Token;
        long myId;
        lock (StateLock)
        {
            if (activeProcessKey != processKey || calibGeneration != generation || activeReverifyId != 0)
            {
                cts.Dispose();
                return;
            }
            myId = ++reverifySeq;
            activeReverifyId = myId;
            reverifyCts = cts;
            reverifyTask = Task.Run(delegate
            {
                try
                {
                    if (token.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc))
                        return;

                    int captureMs = Math.Min(EtwDurationMs, 2500);
                    EtwCalibrationResult etw = CapturePresent(pid, captureMs, token);
                    if (token.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc))
                        return;

                    lock (StateLock)
                    {
                        if (IsCurrentGenerationLocked(processKey, generation, token))
                            directEtwLastVerifyUtc = DateTime.UtcNow;
                    }

                    if (etw.Status != EtwStatus.Succeeded || etw.ThreadId == 0) return;

                    long newCreation;
                    bool newAlive;
                    bool newDenied;
                    if (!TryQueryThreadIdentity(pid, etw.ThreadId, out newCreation, out newAlive, out newDenied) || !newAlive || newCreation <= 0)
                        return;
                    if (etw.FirstEventFileTimeUtc > 0 && newCreation > etw.FirstEventFileTimeUtc)
                        return;
                    if (!IsTargetProcessAlive(pid, startUtc))
                        return;

                    if (etw.ThreadId != boundTid || newCreation != boundCreationTime)
                    {
                        lock (StateLock)
                        {
                            if (IsCurrentGenerationLocked(processKey, generation, token) &&
                                directEtwTid == boundTid &&
                                directEtwCreationTime == boundCreationTime)
                            {
                                targetEpoch++;
                                MarkProcessThreadsForRestoreLocked(pid, etw.ThreadId, newCreation, true);
                                directEtwTid = etw.ThreadId;
                                directEtwCreationTime = newCreation;
                                appliedKey = "";
                                appliedPriorityFailed = false;
                                priorityRetryUntilUtc = DateTime.MinValue;
                                ClearDeniedBindLocked();
                            }
                        }
                        FlushPendingRestores(true);
                    }
                }
                catch (Exception) { }
                finally
                {
                    lock (StateLock)
                    {
                        if (activeReverifyId == myId)
                        {
                            activeReverifyId = 0;
                            reverifyTask = null;
                        }
                        if (object.ReferenceEquals(reverifyCts, cts)) reverifyCts = null;
                    }
                    cts.Dispose();
                }
            });
        }
    }

    private static void StartSilentEtwUpgrade(
        string processKey,
        long generation,
        int pid,
        DateTime startUtc,
        string gameDirectory,
        string version,
        string sha256,
        VerifiedBuildRecord upgradedFromRecord)
    {
        CancellationTokenSource cts = new CancellationTokenSource();
        CancellationToken token = cts.Token;
        long myId;
        lock (StateLock)
        {
            if (activeProcessKey != processKey || calibGeneration != generation || activeUpgradeId != 0 || etwUpgradeAttempted)
            {
                cts.Dispose();
                return;
            }
            myId = ++upgradeSeq;
            activeUpgradeId = myId;
            upgradeCts = cts;
            etwUpgradeAttempted = true;
        }

        string sourceRvaKey = BuildRvaKey(upgradedFromRecord);

        Task createdUpgrade = Task.Run(delegate
        {
            try
            {
                DateTime startLocal = startUtc.ToLocalTime();
                while (!token.IsCancellationRequested && IsCurrentGeneration(processKey, generation))
                {
                    if (!IsTargetProcessAlive(pid, startUtc)) return;
                    if (BehavioralFrameVerifier.IsGameLoopReady(gameDirectory, startLocal)) break;
                    if ((DateTime.UtcNow - startUtc).TotalMilliseconds >= ReadyFallbackMs) break;
                    token.WaitHandle.WaitOne(500);
                }
                if (token.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

                EtwCalibrationResult etw = CapturePresent(pid, EtwDurationMs, token);
                if (token.IsCancellationRequested ||
                    !IsCurrentGeneration(processKey, generation) ||
                    !IsTargetProcessAlive(pid, startUtc) ||
                    etw.Status != EtwStatus.Succeeded ||
                    etw.ThreadId == 0)
                    return;

                long tidCreation;
                bool tidAlive;
                bool tidDenied;
                if (!TryQueryThreadIdentity(pid, etw.ThreadId, out tidCreation, out tidAlive, out tidDenied) || !tidAlive || tidCreation <= 0)
                    return;
                if (etw.FirstEventFileTimeUtc > 0 && tidCreation > etw.FirstEventFileTimeUtc)
                    return;

                string modName;
                long rva;
                bool unique;
                bool resolvedOk = TryResolveUniqueThreadStart(pid, etw.ThreadId, tidCreation, out modName, out rva, out unique);
                if (token.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

                if (resolvedOk && unique)
                {
                    var rec = new VerifiedBuildRecord
                    {
                        Version = version,
                        Sha256 = sha256,
                        ModuleName = modName,
                        StartRva = rva,
                        Source = "etw",
                        VerifiedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
                    };
                    if (TrySaveBuildRecordIfCurrent(processKey, generation, pid, startUtc, token, rec, null))
                    {
                        string newRecordKey = BuildRecordKey(rec);
                        string newRvaKey = BuildRvaKey(rec);
                        lock (StateLock)
                        {
                            if (IsCurrentGenerationLocked(processKey, generation, token))
                            {
                                targetEpoch++;
                                MarkProcessThreadsForRestoreLocked(pid, etw.ThreadId, tidCreation, true);
                                if (!string.IsNullOrEmpty(sourceRvaKey) && sourceRvaKey != newRvaKey)
                                    etwNegatedRvaKeys.Add(sourceRvaKey);
                                etwNegatedRvaKeys.Remove(newRvaKey);
                                invalidatedRecordKeys.Remove(newRecordKey);
                                cachedRvaBlockedUntilUtc = DateTime.MinValue;
                                appliedKey = "";
                                appliedPriorityFailed = false;
                                priorityRetryUntilUtc = DateTime.MinValue;
                                ClearDeniedBindLocked();
                            }
                        }
                        FlushPendingRestores(true);
                    }
                }
                else
                {
                    long confirmCreation;
                    bool confirmAlive;
                    bool confirmDenied;
                    if (!TryQueryThreadIdentity(pid, etw.ThreadId, out confirmCreation, out confirmAlive, out confirmDenied) ||
                        !confirmAlive ||
                        confirmCreation != tidCreation)
                        return;
                    if (!IsTargetProcessAlive(pid, startUtc)) return;

                    VerifiedBuildRecord staleStored = TryLoadBuildRecord(sha256, version, true);
                    VerifiedBuildRecord staleWithSeed = TryLoadBuildRecord(sha256, version, false);
                    TryRemoveNegatedBehaviorRecordIfCurrent(processKey, generation, pid, startUtc, token, upgradedFromRecord);
                    if (staleStored != null && BuildRecordKey(staleStored) != BuildRecordKey(upgradedFromRecord))
                        TryRemoveNegatedBehaviorRecordIfCurrent(processKey, generation, pid, startUtc, token, staleStored);
                    VerifiedBuildRecord staleAfterRemove = TryLoadBuildRecord(sha256, version, false);
                    if (token.IsCancellationRequested || !IsCurrentGeneration(processKey, generation) || !IsTargetProcessAlive(pid, startUtc)) return;

                    lock (StateLock)
                    {
                        if (IsCurrentGenerationLocked(processKey, generation, token))
                        {
                            targetEpoch++;
                            MarkProcessThreadsForRestoreLocked(pid, etw.ThreadId, tidCreation, true);
                            AddNegatedRecordLocked(upgradedFromRecord);
                            AddNegatedRecordLocked(staleStored);
                            AddNegatedRecordLocked(staleWithSeed);
                            AddNegatedRecordLocked(staleAfterRemove);
                            directEtwTid = etw.ThreadId;
                            directEtwCreationTime = tidCreation;
                            directEtwLastVerifyUtc = DateTime.UtcNow;
                            directEtwReason = resolvedOk ? "启动地址非唯一，下局自动重新定位" : "受限句柄模式，本局实时定位";
                            appliedKey = "";
                            appliedPriorityFailed = false;
                            priorityRetryUntilUtc = DateTime.MinValue;
                            ClearDeniedBindLocked();
                        }
                    }
                    FlushPendingRestores(true);
                }
            }
            catch (Exception) { }
            finally
            {
                lock (StateLock)
                {
                    if (activeUpgradeId == myId)
                    {
                        activeUpgradeId = 0;
                        upgradeTask = null;
                    }
                    if (object.ReferenceEquals(upgradeCts, cts)) upgradeCts = null;
                }
                cts.Dispose();
            }
        });
        lock (StateLock)
        {
            if (activeUpgradeId == myId)
                upgradeTask = createdUpgrade;
        }
    }

    private static void ScheduleDeniedRetry(string processKey, long generation, CancellationToken cancel, string statusMessage)
    {
        lock (StateLock)
        {
            if (!IsCurrentGenerationLocked(processKey, generation, cancel)) return;
            retryCount++;
            nextRetryUtc = DateTime.UtcNow.AddMilliseconds(DeniedRetryBackoffMs);
            liveStatus = statusMessage;
            lastCalibrationDeniedStatus = statusMessage;
        }
    }

    private static EtwCalibrationResult CapturePresent(int pid, int maxDurationMs, CancellationToken cancel)
    {
#if TEST
        if (EtwCaptureOverride != null) return EtwCaptureOverride(pid, maxDurationMs, cancel);
#endif
        return DxgiEtwCalibrator.CapturePresentThread(pid, maxDurationMs, cancel);
    }

    private static void SetLiveStatusIfActive(string processKey, long generation, CancellationToken cancel, string message)
    {
        lock (StateLock)
        {
            if (IsCurrentGenerationLocked(processKey, generation, cancel)) liveStatus = message;
        }
    }

    private static void ScheduleRetry(string processKey, long generation, CancellationToken cancel, string message)
    {
        lock (StateLock)
        {
            if (!IsCurrentGenerationLocked(processKey, generation, cancel)) return;
            retryCount++;
            nextRetryUtc = DateTime.UtcNow.AddMilliseconds(RetryDelayMs);
            liveStatus = message;
        }
    }

    private static bool TryGetProcessAffinityMask(int pid, out ulong processMask)
    {
        processMask = 0;
        IntPtr h = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (h == IntPtr.Zero) h = OpenProcess(ProcessQueryInformation, false, pid);
        if (h == IntPtr.Zero) return false;
        try
        {
            UIntPtr procMask;
            UIntPtr sysMask;
            if (!GetProcessAffinityMask(h, out procMask, out sysMask)) return false;
            processMask = procMask.ToUInt64();
            return true;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    private static bool IsTargetProcessAlive(int pid, DateTime expectedStartUtc)
    {
        try
        {
            ProcessInspector.Info info = ProcessInspector.Read(pid);
            return info.Running && info.StartedUtc == expectedStartUtc;
        }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (Win32Exception) { return false; }
    }

    private static bool IsProcessInstanceConfirmedDead(int pid, long expectedStartTicks)
    {
        try
        {
            ProcessInspector.Info info = ProcessInspector.Read(pid);
            if (!info.Running) return true;
            if (expectedStartTicks > 0 && info.StartedUtc.Ticks != expectedStartTicks) return true;
            return false;
        }
        catch (ArgumentException) { return true; }
        catch (InvalidOperationException) { return true; }
        catch (Win32Exception ex)
        {
            return ex.NativeErrorCode != 5;
        }
    }

    private static bool IsElevated()
    {
        try
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
            {
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
        }
        catch (Exception) { return false; }
    }

    private static long FindModuleBase(Process game, string moduleName, out bool accessDenied)
    {
        accessDenied = false;
#if TEST
        if (SimulateModuleAccessDenied)
        {
            accessDenied = true;
            return 0;
        }
#endif
        if (string.IsNullOrEmpty(moduleName) ||
            string.Equals(moduleName, GameResources.Executable, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                return game.MainModule.BaseAddress.ToInt64();
            }
            catch (Win32Exception ex)
            {
                if (ex.NativeErrorCode == 5) accessDenied = true;
                return 0;
            }
            catch (InvalidOperationException)
            {
                return 0;
            }
        }
        try
        {
            foreach (ProcessModule mod in game.Modules)
            {
                if (string.Equals(Path.GetFileName(mod.FileName), moduleName, StringComparison.OrdinalIgnoreCase))
                    return mod.BaseAddress.ToInt64();
            }
        }
        catch (Win32Exception ex)
        {
            if (ex.NativeErrorCode == 5) accessDenied = true;
        }
        catch (InvalidOperationException) { }
        return 0;
    }

    private static bool TryResolveUniqueThreadStart(int pid, int tid, long expectedCreationTime, out string moduleName, out long rva, out bool unique)
    {
        moduleName = null;
        rva = 0;
        unique = false;
#if TEST
        if (SimulateModuleAccessDenied) return false;
#endif

        long targetAddress;
        long actualCreation;
        ThreadStartQueryStatus selfStatus = QueryThreadStartAddress(pid, tid, out targetAddress, out actualCreation);
        if (selfStatus != ThreadStartQueryStatus.Resolved ||
            targetAddress == 0 ||
            actualCreation <= 0 ||
            (expectedCreationTime > 0 && actualCreation != expectedCreationTime))
            return false;

        try
        {
            using (Process game = Process.GetProcessById(pid))
            {
                if (!ResolveModuleAndRva(game, targetAddress, out moduleName, out rva))
                    return false;

                int count = 0;
                int scanDenied = 0;
                int scanUnknown = 0;
                bool foundTargetIdentity = false;
                foreach (ProcessThread item in game.Threads)
                {
                    using (item)
                    {
                        long addr;
                        long cTime;
                        ThreadStartQueryStatus qs = QueryThreadStartAddress(pid, item.Id, out addr, out cTime);
                        if (qs == ThreadStartQueryStatus.Resolved)
                        {
                            if (addr == targetAddress && cTime > 0)
                            {
                                count++;
                                if (item.Id == tid && cTime == actualCreation)
                                    foundTargetIdentity = true;
                            }
                        }
                        else if (qs == ThreadStartQueryStatus.AccessDenied)
                        {
                            scanDenied++;
                        }
                        else if (qs == ThreadStartQueryStatus.UnknownAlive)
                        {
                            scanUnknown++;
                        }
                    }
                }
                if (!foundTargetIdentity) return false;
                unique = count == 1 && scanDenied == 0 && scanUnknown == 0;
                return true;
            }
        }
        catch (ArgumentException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (Win32Exception) { return false; }
    }

    private static bool ResolveModuleAndRva(Process game, long startAddress, out string moduleName, out long rva)
    {
        moduleName = null;
        rva = 0;
        try
        {
            foreach (ProcessModule mod in game.Modules)
            {
                long baseAddr = mod.BaseAddress.ToInt64();
                long endAddr = baseAddr + mod.ModuleMemorySize;
                if (startAddress >= baseAddr && startAddress < endAddr)
                {
                    moduleName = Path.GetFileName(mod.FileName);
                    rva = startAddress - baseAddr;
                    return rva > 0;
                }
            }
        }
        catch (Win32Exception) { }
        catch (InvalidOperationException) { }

        try
        {
            ProcessModule main = game.MainModule;
            long mainBase = main.BaseAddress.ToInt64();
            long mainEnd = mainBase + main.ModuleMemorySize;
            if (startAddress >= mainBase && startAddress < mainEnd)
            {
                moduleName = Path.GetFileName(main.FileName);
                rva = startAddress - mainBase;
                return rva > 0;
            }
        }
        catch (Win32Exception) { }
        catch (InvalidOperationException) { }

        return false;
    }

    private static bool TryFindUniqueEntryThread(int pid, long entryRva, out int entryTid, out long entryCreationTime, out long entryStartAddress, out string detail)
    {
        entryTid = 0;
        entryCreationTime = 0;
        entryStartAddress = 0;
        detail = "";
#if TEST
        if (SimulateModuleAccessDenied)
        {
            detail = "module-denied";
            return false;
        }
#endif
        try
        {
            using (Process game = Process.GetProcessById(pid))
            {
                long baseAddr;
                try
                {
                    baseAddr = game.MainModule.BaseAddress.ToInt64();
                }
                catch (Win32Exception ex)
                {
                    detail = ex.NativeErrorCode == 5 ? "module-denied" : ex.Message;
                    return false;
                }
                long targetAddress = baseAddr + entryRva;
                var candidates = new List<int>();
                var candidateCreations = new List<long>();
                int denied = 0;
                int unknownAlive = 0;
                foreach (ProcessThread item in game.Threads)
                {
                    using (item)
                    {
                        long addr;
                        long cTime;
                        ThreadStartQueryStatus qs = QueryThreadStartAddress(pid, item.Id, out addr, out cTime);
                        if (qs == ThreadStartQueryStatus.Resolved)
                        {
                            if (addr == targetAddress && cTime > 0)
                            {
                                candidates.Add(item.Id);
                                candidateCreations.Add(cTime);
                            }
                        }
                        else if (qs == ThreadStartQueryStatus.AccessDenied)
                        {
                            denied++;
                        }
                        else if (qs == ThreadStartQueryStatus.UnknownAlive)
                        {
                            unknownAlive++;
                        }
                    }
                }
                if (denied > 0)
                {
                    detail = "thread-denied";
                    return false;
                }
                if (unknownAlive > 0)
                {
                    detail = "部分存活线程入口暂不可读";
                    return false;
                }
                if (candidates.Count == 1)
                {
                    entryTid = candidates[0];
                    entryCreationTime = candidateCreations[0];
                    entryStartAddress = targetAddress;
                    return true;
                }
                if (candidates.Count == 0)
                {
                    detail = "等待匹配的入口线程出现";
                    return false;
                }
                detail = "存在多个同入口地址线程";
                return false;
            }
        }
        catch (ArgumentException) { detail = "游戏进程已退出"; return false; }
        catch (InvalidOperationException) { detail = "游戏进程状态变化"; return false; }
        catch (Win32Exception ex)
        {
            detail = ex.NativeErrorCode == 5 ? "thread-denied" : ex.Message;
            return false;
        }
    }

    private static HandleIdentityStatus QueryHandleIdentity(IntPtr threadHandle, int expectedPid, out long creationTime)
    {
        creationTime = 0;
#if TEST
        if (SimulateHandleIdentityQueryFailed)
            return HandleIdentityStatus.QueryFailed;
#endif
        uint ownerPid = GetProcessIdOfThread(threadHandle);
        if (ownerPid == 0)
        {
            uint ec;
            if (GetExitCodeThread(threadHandle, out ec) && ec != StillActive)
                return HandleIdentityStatus.ConfirmedExitedOrOtherPid;
            return HandleIdentityStatus.QueryFailed;
        }
        if (ownerPid != (uint)expectedPid)
            return HandleIdentityStatus.ConfirmedExitedOrOtherPid;

        uint exitCode;
        if (!GetExitCodeThread(threadHandle, out exitCode))
            return HandleIdentityStatus.QueryFailed;
        if (exitCode != StillActive)
            return HandleIdentityStatus.ConfirmedExitedOrOtherPid;

        FileTime creation, exit, kernel, user;
        if (!GetThreadTimes(threadHandle, out creation, out exit, out kernel, out user))
        {
            if (GetExitCodeThread(threadHandle, out exitCode) && exitCode != StillActive)
                return HandleIdentityStatus.ConfirmedExitedOrOtherPid;
            return HandleIdentityStatus.QueryFailed;
        }
        creationTime = ((long)creation.High << 32) | (long)creation.Low;
        return creationTime > 0 ? HandleIdentityStatus.AliveMatchPid : HandleIdentityStatus.QueryFailed;
    }

    private static ThreadIdentityQueryStatus TryQueryThreadIdentityStatus(int pid, int tid, out long creationTime)
    {
        creationTime = 0;
#if TEST
        IdentityOpenAttempts++;
        if (SimulateAllOpenThreadDenied)
            return ThreadIdentityQueryStatus.AccessDenied;
        if (SimulateExitedTid != 0 && tid == SimulateExitedTid)
            return ThreadIdentityQueryStatus.ConfirmedExitedOrOtherPid;
#endif
        IntPtr h = OpenThread(ThreadQueryLimitedInformation, false, (uint)tid);
        if (h == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == 87 || err == 5)
            {
                h = OpenThread(ThreadQueryInformation, false, (uint)tid);
                if (h == IntPtr.Zero) err = Marshal.GetLastWin32Error();
            }
            if (h == IntPtr.Zero)
            {
                if (err == 87) return ThreadIdentityQueryStatus.ConfirmedExitedOrOtherPid;
                if (err == 5) return ThreadIdentityQueryStatus.AccessDenied;
                return ThreadIdentityQueryStatus.QueryFailed;
            }
        }
        try
        {
            HandleIdentityStatus hs = QueryHandleIdentity(h, pid, out creationTime);
            if (hs == HandleIdentityStatus.AliveMatchPid) return ThreadIdentityQueryStatus.Alive;
            if (hs == HandleIdentityStatus.ConfirmedExitedOrOtherPid) return ThreadIdentityQueryStatus.ConfirmedExitedOrOtherPid;
            return ThreadIdentityQueryStatus.QueryFailed;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    private static bool TryQueryThreadIdentity(int pid, int tid, out long creationTime, out bool alive, out bool accessDenied)
    {
        creationTime = 0;
        alive = false;
        accessDenied = false;
        ThreadIdentityQueryStatus st = TryQueryThreadIdentityStatus(pid, tid, out creationTime);
        if (st == ThreadIdentityQueryStatus.Alive)
        {
            alive = true;
            return true;
        }
        if (st == ThreadIdentityQueryStatus.AccessDenied)
            accessDenied = true;
        return false;
    }

    private static ThreadStartQueryStatus QueryThreadStartAddress(int pid, int tid, out long startAddress, out long creationTime)
    {
        startAddress = 0;
        creationTime = 0;
#if TEST
        ThreadStartScanAttempts++;
        if (SimulateThreadStartDenied || SimulateAllOpenThreadDenied)
            return ThreadStartQueryStatus.AccessDenied;
        if (SimulateThreadStartUnknownTid != 0 && tid == SimulateThreadStartUnknownTid)
            return ThreadStartQueryStatus.UnknownAlive;
#endif
        IntPtr h = OpenThread(ThreadQueryInformation, false, (uint)tid);
        if (h == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == 87) return ThreadStartQueryStatus.NotTargetAlive;
            if (err == 5)
            {
                IntPtr hLim = OpenThread(ThreadQueryLimitedInformation, false, (uint)tid);
                if (hLim != IntPtr.Zero)
                {
                    try
                    {
                        uint limOwner = GetProcessIdOfThread(hLim);
#if TEST
                        if (SimulatePidQueryZeroTid != 0 && tid == SimulatePidQueryZeroTid)
                            limOwner = 0;
#endif
                        if (limOwner != 0 && limOwner != (uint)pid)
                            return ThreadStartQueryStatus.NotTargetAlive;
                        uint limExit;
                        if (GetExitCodeThread(hLim, out limExit) && limExit != StillActive)
                            return ThreadStartQueryStatus.NotTargetAlive;
                    }
                    finally
                    {
                        CloseHandle(hLim);
                    }
                }
                return ThreadStartQueryStatus.AccessDenied;
            }
            return ThreadStartQueryStatus.UnknownAlive;
        }
        try
        {
            uint ownerPid = GetProcessIdOfThread(h);
#if TEST
            if (SimulatePidQueryZeroTid != 0 && tid == SimulatePidQueryZeroTid)
                ownerPid = 0;
#endif
            if (ownerPid == 0)
            {
                int pidErr = Marshal.GetLastWin32Error();
                uint exitCheck;
                if (GetExitCodeThread(h, out exitCheck) && exitCheck != StillActive)
                    return ThreadStartQueryStatus.NotTargetAlive;
                return pidErr == 5 ? ThreadStartQueryStatus.AccessDenied : ThreadStartQueryStatus.UnknownAlive;
            }
            if (ownerPid != (uint)pid)
                return ThreadStartQueryStatus.NotTargetAlive;

            uint exitCode;
            if (!GetExitCodeThread(h, out exitCode))
                return ThreadStartQueryStatus.UnknownAlive;
            if (exitCode != StillActive)
                return ThreadStartQueryStatus.NotTargetAlive;

            FileTime creation, exit, kernel, user;
            if (!GetThreadTimes(h, out creation, out exit, out kernel, out user))
            {
                if (GetExitCodeThread(h, out exitCode) && exitCode != StillActive)
                    return ThreadStartQueryStatus.NotTargetAlive;
                return ThreadStartQueryStatus.UnknownAlive;
            }
            creationTime = ((long)creation.High << 32) | (long)creation.Low;
            if (creationTime <= 0)
                return ThreadStartQueryStatus.UnknownAlive;

            IntPtr addr;
            int length;
            int ntStatus = NtQueryInformationThread(h, 9, out addr, IntPtr.Size, out length);
            if (ntStatus != 0 || addr == IntPtr.Zero)
            {
                if (GetExitCodeThread(h, out exitCode) && exitCode != StillActive)
                    return ThreadStartQueryStatus.NotTargetAlive;
                if (unchecked((uint)ntStatus) == StatusAccessDeniedNt)
                    return ThreadStartQueryStatus.AccessDenied;
                return ThreadStartQueryStatus.UnknownAlive;
            }
            startAddress = addr.ToInt64();
            return startAddress != 0 ? ThreadStartQueryStatus.Resolved : ThreadStartQueryStatus.UnknownAlive;
        }
        finally
        {
            CloseHandle(h);
        }
    }

#if TEST
    internal static bool BindAndPrioritizeThread(
        int pid,
        int tid,
        long expectedStartAddress,
        long expectedCreationTime,
        int cpu,
        bool boostPriority,
        out ulong prevAffinityMask,
        out int origPriority,
        out bool priorityModified,
        out bool priorityFailed,
        out string denyStage)
    {
        int appliedPrioOut;
        bool prioResetDone;
        return BindAndPrioritizeThreadCore(
            pid,
            tid,
            expectedStartAddress,
            expectedCreationTime,
            cpu,
            boostPriority,
            false,
            ThreadPriorityErrorReturn,
            out prevAffinityMask,
            out origPriority,
            out appliedPrioOut,
            out priorityModified,
            out prioResetDone,
            out priorityFailed,
            out denyStage);
    }
#endif

    private static bool BindAndPrioritizeThreadCore(
        int pid,
        int tid,
        long expectedStartAddress,
        long expectedCreationTime,
        int cpu,
        bool boostPriority,
        bool hasExistingPriorityMod,
        int restoreTargetPriority,
        out ulong prevAffinityMask,
        out int origPriority,
        out int appliedPriorityOut,
        out bool priorityModifiedThisCall,
        out bool priorityResetDone,
        out bool priorityFailed,
        out string denyStage)
    {
        prevAffinityMask = 0;
        origPriority = ThreadPriorityErrorReturn;
        appliedPriorityOut = ThreadPriorityErrorReturn;
        priorityModifiedThisCall = false;
        priorityResetDone = false;
        priorityFailed = false;
        denyStage = null;
        if (expectedCreationTime <= 0) return false;
        bool limitedHandle = false;
        IntPtr thread = IntPtr.Zero;
        int err = 0;

#if TEST
        BindOpenAttempts++;
        bool skipFull = SimulateFullOpenThreadDenied || SimulateAllOpenThreadDenied || SimulateBindOpenThreadDenied;
#else
        bool skipFull = false;
#endif
        if (!skipFull)
        {
            thread = OpenThread(ThreadQueryInformation | ThreadSetInformation, false, (uint)tid);
            if (thread == IntPtr.Zero) err = Marshal.GetLastWin32Error();
        }
        else
        {
            err = 5;
        }

        if (thread == IntPtr.Zero && err == 5)
        {
#if TEST
            bool skipLimited = SimulateAllOpenThreadDenied || SimulateBindOpenThreadDenied;
#else
            bool skipLimited = false;
#endif
            if (!skipLimited)
            {
                thread = OpenThread(ThreadQueryLimitedInformation | ThreadSetLimitedInformation, false, (uint)tid);
                if (thread != IntPtr.Zero) limitedHandle = true;
                else err = Marshal.GetLastWin32Error();
            }
        }

        if (thread == IntPtr.Zero)
        {
            if (err == 5) denyStage = "OpenThread";
            return false;
        }
        try
        {
            long actualCreation;
            if (QueryHandleIdentity(thread, pid, out actualCreation) != HandleIdentityStatus.AliveMatchPid ||
                actualCreation != expectedCreationTime)
            {
                return false;
            }
            if (expectedStartAddress != 0 && !limitedHandle)
            {
                IntPtr addr;
                int length;
                if (NtQueryInformationThread(thread, 9, out addr, IntPtr.Size, out length) != 0 || addr.ToInt64() != expectedStartAddress)
                    return false;
            }

#if TEST
            int currentPrio = SimulateGetPriorityFailed ? ThreadPriorityErrorReturn : GetThreadPriority(thread);
            UIntPtr prev = SimulateTerminatingOnSetAffinity
                ? UIntPtr.Zero
                : SetThreadAffinityMask(thread, new UIntPtr(1UL << cpu));
            int affErr = SimulateTerminatingOnSetAffinity ? 5 : Marshal.GetLastWin32Error();
#else
            int currentPrio = GetThreadPriority(thread);
            UIntPtr prev = SetThreadAffinityMask(thread, new UIntPtr(1UL << cpu));
            int affErr = Marshal.GetLastWin32Error();
#endif
            if (prev == UIntPtr.Zero)
            {
                uint postExit;
#if TEST
                bool confirmedExitedAfterAff = SimulateTerminatingOnSetAffinity ||
                    (GetExitCodeThread(thread, out postExit) && postExit != StillActive);
#else
                bool confirmedExitedAfterAff = GetExitCodeThread(thread, out postExit) && postExit != StillActive;
#endif
                if (confirmedExitedAfterAff)
                    return false;
                if (affErr == 5)
                {
                    denyStage = "SetAffinity";
                    return false;
                }
                if (affErr == 87)
                    return false;
                throw new Win32Exception(affErr);
            }
            prevAffinityMask = prev.ToUInt64();
            origPriority = currentPrio;
            appliedPriorityOut = currentPrio;

            if (boostPriority)
            {
                if (!hasExistingPriorityMod)
                {
                    if (currentPrio == ThreadPriorityErrorReturn)
                    {
                        priorityModifiedThisCall = false;
                        priorityFailed = true;
                    }
                    else if (currentPrio >= ThreadPriorityAboveNormal)
                    {
                        appliedPriorityOut = currentPrio;
                        priorityModifiedThisCall = false;
                        priorityFailed = false;
                    }
                    else
                    {
#if TEST
                        bool prioOk = !SimulateSetPriorityFailed && SetThreadPriority(thread, ThreadPriorityAboveNormal);
#else
                        bool prioOk = SetThreadPriority(thread, ThreadPriorityAboveNormal);
#endif
                        if (prioOk)
                        {
                            origPriority = currentPrio;
                            appliedPriorityOut = ThreadPriorityAboveNormal;
                            priorityModifiedThisCall = true;
                            priorityFailed = false;
                        }
                        else
                        {
                            appliedPriorityOut = currentPrio;
                            priorityModifiedThisCall = false;
                            priorityFailed = true;
                        }
                    }
                }
                else
                {
                    if (currentPrio == ThreadPriorityAboveNormal)
                    {
                        appliedPriorityOut = currentPrio;
                        priorityModifiedThisCall = false;
                        priorityFailed = false;
                    }
                    else
                    {
#if TEST
                        bool prioOk = !SimulateSetPriorityFailed && SetThreadPriority(thread, ThreadPriorityAboveNormal);
#else
                        bool prioOk = SetThreadPriority(thread, ThreadPriorityAboveNormal);
#endif
                        if (prioOk)
                        {
                            appliedPriorityOut = ThreadPriorityAboveNormal;
                            priorityModifiedThisCall = false;
                            priorityFailed = false;
                        }
                        else
                        {
                            appliedPriorityOut = currentPrio;
                            priorityModifiedThisCall = false;
                            priorityFailed = true;
                        }
                    }
                }
            }
            else if (hasExistingPriorityMod)
            {
                if (restoreTargetPriority == ThreadPriorityErrorReturn)
                {
                    appliedPriorityOut = currentPrio;
                    priorityResetDone = false;
                    priorityFailed = true;
                }
                else if (currentPrio == restoreTargetPriority)
                {
                    appliedPriorityOut = currentPrio;
                    priorityResetDone = true;
                    priorityFailed = false;
                }
                else
                {
#if TEST
                    bool prioOk = !SimulateSetPriorityFailed && SetThreadPriority(thread, restoreTargetPriority);
#else
                    bool prioOk = SetThreadPriority(thread, restoreTargetPriority);
#endif
                    if (prioOk)
                    {
                        appliedPriorityOut = restoreTargetPriority;
                        priorityResetDone = true;
                        priorityFailed = false;
                    }
                    else
                    {
                        appliedPriorityOut = currentPrio;
                        priorityResetDone = false;
                        priorityFailed = true;
                    }
                }
            }
            return true;
        }
        finally
        {
            CloseHandle(thread);
        }
    }

    private static void FlushPendingRestores(bool forceNow)
    {
        lock (ThreadMutationLock)
        {
            FlushPendingRestoresUnlocked(forceNow);
        }
    }

    private static void FlushPendingRestoresUnlocked(bool forceNow)
    {
        DateTime now = DateTime.UtcNow;
        var toAttempt = new List<BoundThreadRecord>();
        lock (StateLock)
        {
            foreach (BoundThreadRecord r in sessionThreads.Values)
            {
                if (!r.NeedsRestore) continue;
                if (forceNow || now >= r.NextRestoreAttemptUtc)
                    toAttempt.Add(r.Clone());
            }
        }
        if (toAttempt.Count == 0) return;

        for (int i = 0; i < toAttempt.Count; i++)
        {
            BoundThreadRecord snap = toAttempt[i];
            bool completed = TryRestoreBoundThread(snap);
            lock (StateLock)
            {
                BoundThreadRecord live;
                if (!sessionThreads.TryGetValue(snap.Key, out live)) continue;
                if (!live.NeedsRestore || live.BindEpoch != snap.BindEpoch) continue;
                if (completed)
                {
                    sessionThreads.Remove(snap.Key);
                }
                else
                {
                    live.AffinityModified = snap.AffinityModified;
                    live.PriorityModified = snap.PriorityModified;
                    live.NextRestoreAttemptUtc = DateTime.UtcNow.AddMilliseconds(DeniedRetryBackoffMs);
                }
            }
        }
    }

    private static bool TryRestoreBoundThread(BoundThreadRecord prev)
    {
        if (prev == null || prev.Tid == 0 || prev.CreationTime <= 0) return true;
        if (!prev.AffinityModified && !prev.PriorityModified) return true;

        IntPtr thread = IntPtr.Zero;
        int err = 0;
#if TEST
        bool skipRestoreOpen = SimulateRestoreOpenThreadDenied || SimulateAllOpenThreadDenied;
#else
        bool skipRestoreOpen = false;
#endif
        if (!skipRestoreOpen)
        {
            thread = OpenThread(ThreadQueryInformation | ThreadSetInformation, false, (uint)prev.Tid);
            if (thread == IntPtr.Zero)
            {
                err = Marshal.GetLastWin32Error();
                if (err == 5 || err == 87)
                {
                    thread = OpenThread(ThreadQueryLimitedInformation | ThreadSetLimitedInformation, false, (uint)prev.Tid);
                    if (thread == IntPtr.Zero) err = Marshal.GetLastWin32Error();
                }
            }
        }
        else
        {
            err = 5;
        }

        if (thread == IntPtr.Zero)
        {
            if (err == 87) return true;
            if (IsProcessInstanceConfirmedDead(prev.Pid, prev.ProcessStartTicks)) return true;
            long probeCreation;
            ThreadIdentityQueryStatus probeStatus = TryQueryThreadIdentityStatus(prev.Pid, prev.Tid, out probeCreation);
            if (probeStatus == ThreadIdentityQueryStatus.ConfirmedExitedOrOtherPid)
                return true;
            if (probeStatus == ThreadIdentityQueryStatus.Alive && probeCreation != prev.CreationTime)
                return true;
            return false;
        }

        try
        {
            long actualCreation;
            HandleIdentityStatus idStatus = QueryHandleIdentity(thread, prev.Pid, out actualCreation);
            if (idStatus == HandleIdentityStatus.ConfirmedExitedOrOtherPid)
                return true;
            if (idStatus == HandleIdentityStatus.QueryFailed)
                return false;
            if (actualCreation != prev.CreationTime)
                return true;

            bool affinityDone = true;
            if (prev.AffinityModified && prev.OriginalAffinityMask != 0 && prev.OriginalAffinityMask != prev.AppliedAffinityMask)
            {
                ulong procMask;
                bool hasProcMask = TryGetProcessAffinityMask(prev.Pid, out procMask);
                ulong targetRestore = hasProcMask ? (prev.OriginalAffinityMask & procMask) : prev.OriginalAffinityMask;
                if (targetRestore == 0 && hasProcMask) targetRestore = procMask;
                if (targetRestore != 0)
                {
                    UIntPtr beforeRestore = SetThreadAffinityMask(thread, new UIntPtr(targetRestore));
                    if (beforeRestore == UIntPtr.Zero)
                    {
                        uint ec;
                        if (GetExitCodeThread(thread, out ec) && ec != StillActive) return true;
                        affinityDone = false;
                    }
                    else
                    {
                        if (beforeRestore.ToUInt64() != prev.AppliedAffinityMask)
                            SetThreadAffinityMask(thread, beforeRestore);
                        prev.AffinityModified = false;
                    }
                }
                else
                {
                    prev.AffinityModified = false;
                }
            }
            else
            {
                prev.AffinityModified = false;
            }

            bool priorityDone = true;
            if (prev.PriorityModified && prev.OriginalPriority != ThreadPriorityErrorReturn)
            {
                int curPrio = GetThreadPriority(thread);
                if (curPrio == ThreadPriorityErrorReturn)
                {
                    uint ec;
                    if (GetExitCodeThread(thread, out ec) && ec != StillActive) return true;
                    priorityDone = false;
                }
                else if (curPrio != prev.AppliedPriority)
                {
                    prev.PriorityModified = false;
                }
                else
                {
#if TEST
                    bool prioRestored = !SimulateSetPriorityFailed && SetThreadPriority(thread, prev.OriginalPriority);
#else
                    bool prioRestored = SetThreadPriority(thread, prev.OriginalPriority);
#endif
                    if (prioRestored)
                    {
                        prev.PriorityModified = false;
                    }
                    else
                    {
                        uint ec;
                        if (GetExitCodeThread(thread, out ec) && ec != StillActive) return true;
                        priorityDone = false;
                    }
                }
            }
            else if (!prev.PriorityModified)
            {
                prev.PriorityModified = false;
            }

            return affinityDone && priorityDone;
        }
        finally
        {
            CloseHandle(thread);
        }
    }

    private static string FormatAccessDeniedStatus(string stage)
    {
        if (!IsElevated())
            return "绑定失败（" + stage + " 拒绝访问）：请以管理员身份运行。";
        return "绑定失败：被反作弊/系统拦截（" + stage + " 拒绝访问），预读仍可用。";
    }

    private static string BoostSuffix(bool boostPriority, bool priorityFailed)
    {
        if (boostPriority)
            return priorityFailed ? " · 优先级提升被拒" : " · 优先级：高于正常";
        return priorityFailed ? " · 优先级恢复被拒" : "";
    }

    private static string FormatBoundStatus(int tid, int cpu, string source, bool boostPriority, bool priorityFailed)
    {
        string badge;
        if (string.Equals(source, "wpr", StringComparison.OrdinalIgnoreCase)) badge = "WPR 已验证";
        else if (string.Equals(source, "etw", StringComparison.OrdinalIgnoreCase)) badge = "ETW 自动验证";
        else badge = "三特征复核";
        return "已绑定出帧线程 " + tid + " 至 CPU " + cpu + "（" + badge + BoostSuffix(boostPriority, priorityFailed) + "）。";
    }
}
