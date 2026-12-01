using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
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
    private const int ThreadPriorityNormal = 0;
    private const int ThreadPriorityAboveNormal = 1;

    internal static string StorePath = VerifiedBuildStore.DefaultPath();
    internal static int ReadyFallbackMs = 25000;
    internal static int EtwDurationMs = 4000;
    internal static int BehaviorRounds = 2;
    internal static int BehaviorSampleMs = 1500;
    internal static double BehaviorMinCpuMs = 150.0;
    internal static double BehaviorDominanceRatio = 1.35;
    internal static int MinWindowWidth = 320;
    internal static int MinWindowHeight = 200;
    internal static int RetryDelayMs = 5000;
    internal static int MaxRetries = 12;

#if TEST
    internal static Func<int, int, CancellationToken, EtwCalibrationResult> EtwCaptureOverride;
    internal static bool SimulateModuleAccessDenied;
    internal static bool SimulateFullOpenThreadDenied;
    internal static bool SimulateAllOpenThreadDenied;
#endif

    private static readonly object StateLock = new object();
    private static readonly int Group0ProcessorLimit = Math.Min(CpuTopology.Detect().Group0ProcessorCount, 64);
    private static string activeProcessKey = "";
    private static string appliedKey = "";
    private static int directEtwTid;
    private static string directEtwReason = "";
    private static bool moduleReadBlocked;
    private static string mismatchMessage;
    private static int retryCount;
    private static DateTime nextRetryUtc = DateTime.MinValue;
    private static bool etwUpgradeAttempted;
    private static bool etwUpgradeInFlight;
    private static bool forceRecalibrateActive;
    private static string liveStatus = "";
    private static CancellationTokenSource calibCts;
    private static Task calibTask;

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
    private static extern UIntPtr SetThreadAffinityMask(IntPtr thread, UIntPtr mask);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetThreadPriority(IntPtr thread, int priority);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(IntPtr thread, int infoClass, out IntPtr information, int length, out int returnLength);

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

    internal static void Cancel()
    {
        CancellationTokenSource oldCts;
        lock (StateLock)
        {
            oldCts = calibCts;
            calibCts = null;
            calibTask = null;
            ResetSessionFieldsLocked();
            activeProcessKey = "";
        }
        if (oldCts != null)
        {
            try { oldCts.Cancel(); }
            catch (ObjectDisposedException) { }
        }
    }

    internal static void ForceRecalibrate(string gameDirectory)
    {
        CancellationTokenSource oldCts;
        lock (StateLock)
        {
            oldCts = calibCts;
            calibCts = null;
            calibTask = null;
            appliedKey = "";
            directEtwTid = 0;
            directEtwReason = "";
            moduleReadBlocked = false;
            mismatchMessage = null;
            retryCount = 0;
            nextRetryUtc = DateTime.MinValue;
            etwUpgradeAttempted = false;
            etwUpgradeInFlight = false;
            forceRecalibrateActive = true;
            liveStatus = "正在准备重新标定出帧线程…";
        }
        if (oldCts != null)
        {
            try { oldCts.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        if (!string.IsNullOrEmpty(gameDirectory))
        {
            string expected = Path.GetFullPath(Path.Combine(gameDirectory, GameResources.Executable));
            if (File.Exists(expected))
            {
                try
                {
                    string sha = VerifiedBuildStore.ComputeFileSha256Cached(expected);
                    new VerifiedBuildStore(StorePath).RemoveBySha256(sha);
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
                if (sawAccessDenied) return "无法读取游戏进程权限，请尝试以管理员身份运行。";
                ResetIfActiveSession();
                return "等待游戏对局启动。";
            }
            if (matches.Count != 1) return "线程绑定未执行：找到多个对局进程。";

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
            bool forceActive;
            bool currentModuleReadBlocked;
            string currentApplied;
            int currentDirectTid;
            string currentDirectReason;
            string currentMismatch;
            int currentRetries;
            DateTime currentNextRetry;
            bool currentUpgradeAttempted;
            bool currentUpgradeInFlight;
            string currentLiveStatus;
            bool workerBusy;

            lock (StateLock)
            {
                if (activeProcessKey != processKey)
                {
                    staleCts = calibCts;
                    calibCts = null;
                    calibTask = null;
                    ResetSessionFieldsLocked();
                    activeProcessKey = processKey;
                }
                forceActive = forceRecalibrateActive;
                currentModuleReadBlocked = moduleReadBlocked;
                currentApplied = appliedKey;
                currentDirectTid = directEtwTid;
                currentDirectReason = directEtwReason;
                currentMismatch = mismatchMessage;
                currentRetries = retryCount;
                currentNextRetry = nextRetryUtc;
                currentUpgradeAttempted = etwUpgradeAttempted;
                currentUpgradeInFlight = etwUpgradeInFlight;
                currentLiveStatus = liveStatus;
                workerBusy = calibTask != null && !calibTask.IsCompleted;
            }
            if (staleCts != null)
            {
                try { staleCts.Cancel(); }
                catch (ObjectDisposedException) { }
            }

            string sha256;
            if (!VerifiedBuildStore.TryGetCachedSha256(expected, out sha256))
            {
                if (!workerBusy)
                    StartCalibrationWorker(processKey, game.Id, startUtc, expected, gameDirectory, version, forceActive || currentModuleReadBlocked);
                lock (StateLock)
                {
                    return string.IsNullOrEmpty(liveStatus) ? "正在读取游戏版本指纹…" : liveStatus;
                }
            }

            if (!forceActive && !currentModuleReadBlocked)
            {
                VerifiedBuildRecord record = new VerifiedBuildStore(StorePath).TryGet(sha256, version, false);
                if (record != null)
                {
                    bool modDenied;
                    long modBase = FindModuleBase(game, record.ModuleName, out modDenied);
                    if (modDenied)
                    {
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey) moduleReadBlocked = true;
                        }
                        currentModuleReadBlocked = true;
                    }
                    else
                    {
                        if (modBase == 0) return "等待游戏模块 " + record.ModuleName + " 加载…";

                        long targetAddress = modBase + record.StartRva;
                        var candidateIds = new List<int>();
                        int denied = 0;
                        foreach (ProcessThread item in game.Threads)
                        {
                            using (item)
                            {
                                long addr;
                                bool threadDenied;
                                if (TryGetThreadStartAddress(game.Id, item.Id, out addr, out threadDenied))
                                {
                                    if (addr == targetAddress) candidateIds.Add(item.Id);
                                }
                                else if (threadDenied)
                                {
                                    denied++;
                                }
                            }
                        }

                        if (candidateIds.Count == 0)
                            return denied > 0 ? "未找到目标线程；部分线程无法读取，尝试管理员运行。" : "等待出帧线程出现。";
                        if (candidateIds.Count != 1)
                            return "线程绑定未执行：找到多个匹配线程。";

                        int tid = candidateIds[0];
                        string bindKey = processKey + ":" + cpu + ":" + (boostPriority ? "1" : "0") + ":" + record.Source + ":" + tid;
                        if (currentApplied != bindKey)
                        {
                            string denyStage;
                            if (!BindAndPrioritizeThread(game.Id, tid, targetAddress, cpu, boostPriority, out denyStage))
                            {
                                if (!string.IsNullOrEmpty(denyStage)) return FormatAccessDeniedStatus(denyStage);
                                return "线程状态已变化，等待重新确认。";
                            }
                            lock (StateLock)
                            {
                                if (activeProcessKey == processKey) appliedKey = bindKey;
                            }
                        }

                        if (string.Equals(record.Source, "behavior", StringComparison.OrdinalIgnoreCase) &&
                            !currentUpgradeAttempted &&
                            !currentUpgradeInFlight &&
                            !workerBusy &&
                            IsElevated())
                        {
                            StartSilentEtwUpgrade(processKey, game.Id, startUtc, gameDirectory, version, sha256);
                        }

                        return FormatBoundStatus(tid, cpu, record.Source, boostPriority);
                    }
                }
            }

            if (currentDirectTid != 0)
            {
                string bindKey = processKey + ":" + cpu + ":" + (boostPriority ? "1" : "0") + ":etw-direct:" + currentDirectTid;
                bool ok = currentApplied == bindKey;
                if (!ok)
                {
                    string denyStage;
                    ok = BindAndPrioritizeThread(game.Id, currentDirectTid, 0, cpu, boostPriority, out denyStage);
                    if (ok)
                    {
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey) appliedKey = bindKey;
                        }
                    }
                    else if (!string.IsNullOrEmpty(denyStage))
                    {
                        return FormatAccessDeniedStatus(denyStage);
                    }
                    else
                    {
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey)
                            {
                                directEtwTid = 0;
                                directEtwReason = "";
                                appliedKey = "";
                            }
                        }
                    }
                }
                if (ok)
                {
                    string reason = string.IsNullOrEmpty(currentDirectReason) ? "启动地址非唯一，下局自动重新定位" : currentDirectReason;
                    return "已通过 ETW 实时绑定出帧线程 " + currentDirectTid + " 至 CPU " + cpu +
                        "（" + reason + BoostSuffix(boostPriority) + "）。";
                }
            }

            if (!string.IsNullOrEmpty(currentMismatch))
                return currentMismatch;

            if (!workerBusy)
            {
                if (currentRetries >= MaxRetries)
                    return "自动标定未确认稳定渲染线程，可点击「重新标定」重试。";
                if (DateTime.UtcNow >= currentNextRetry)
                    StartCalibrationWorker(processKey, game.Id, startUtc, expected, gameDirectory, version, forceActive || currentModuleReadBlocked);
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

    private static void ResetIfActiveSession()
    {
        CancellationTokenSource oldCts = null;
        lock (StateLock)
        {
            if (activeProcessKey != "")
            {
                oldCts = calibCts;
                calibCts = null;
                calibTask = null;
                ResetSessionFieldsLocked();
                activeProcessKey = "";
            }
        }
        if (oldCts != null)
        {
            try { oldCts.Cancel(); }
            catch (ObjectDisposedException) { }
        }
    }

    private static void ResetSessionFieldsLocked()
    {
        appliedKey = "";
        directEtwTid = 0;
        directEtwReason = "";
        moduleReadBlocked = false;
        mismatchMessage = null;
        retryCount = 0;
        nextRetryUtc = DateTime.MinValue;
        etwUpgradeAttempted = false;
        etwUpgradeInFlight = false;
        forceRecalibrateActive = false;
        liveStatus = "";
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
        string verText = string.IsNullOrEmpty(version) ? "版本未知" : version;
        lock (StateLock)
        {
            if (activeProcessKey != processKey) { cts.Dispose(); return; }
            if (calibTask != null && !calibTask.IsCompleted) { cts.Dispose(); return; }
            if (calibCts != null)
            {
                try { calibCts.Cancel(); }
                catch (ObjectDisposedException) { }
            }
            calibCts = cts;
            liveStatus = "正在读取游戏版本指纹…";
            calibTask = Task.Run(delegate
            {
                RunCalibration(processKey, pid, startUtc, exePath, gameDirectory, version, verText, skipCachedLookup, cts.Token);
            });
        }
    }

    private static void RunCalibration(
        string processKey,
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
            if (cancel.IsCancellationRequested) return;

            var store = new VerifiedBuildStore(StorePath);
            if (!skipCachedLookup)
            {
                VerifiedBuildRecord existing = store.TryGet(sha256, version, false);
                if (existing != null)
                {
                    SetLiveStatusIfActive(processKey, "");
                    return;
                }
            }

            SetLiveStatusIfActive(processKey, "新版本 " + verText + "：等待进入对局画面后自动标定出帧线程…");
            DateTime startLocal = startUtc.ToLocalTime();
            while (!cancel.IsCancellationRequested)
            {
                if (!IsTargetProcessAlive(pid, startUtc)) return;
                if (BehavioralFrameVerifier.IsGameLoopReady(gameDirectory, startLocal)) break;
                if ((DateTime.UtcNow - startUtc).TotalMilliseconds >= ReadyFallbackMs) break;
                cancel.WaitHandle.WaitOne(300);
            }
            if (cancel.IsCancellationRequested || !IsTargetProcessAlive(pid, startUtc)) return;

            SetLiveStatusIfActive(processKey, "新版本 " + verText + "：正在通过实时 DXGI ETW 标定出帧线程（约 3 秒）…");
            EtwCalibrationResult etwResult = CapturePresent(pid, EtwDurationMs, cancel);
            if (cancel.IsCancellationRequested || !IsTargetProcessAlive(pid, startUtc)) return;

            if (etwResult.Status == EtwStatus.Succeeded && etwResult.ThreadId != 0)
            {
                string moduleName;
                long rva;
                bool unique;
                if (TryResolveUniqueThreadStart(pid, etwResult.ThreadId, out moduleName, out rva, out unique))
                {
                    if (unique)
                    {
                        store.Save(new VerifiedBuildRecord
                        {
                            Version = version,
                            Sha256 = sha256,
                            ModuleName = moduleName,
                            StartRva = rva,
                            Source = "etw",
                            VerifiedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
                        });
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey)
                            {
                                forceRecalibrateActive = false;
                                liveStatus = "";
                            }
                        }
                    }
                    else
                    {
                        lock (StateLock)
                        {
                            if (activeProcessKey == processKey)
                            {
                                directEtwTid = etwResult.ThreadId;
                                directEtwReason = "启动地址非唯一，下局自动重新定位";
                                forceRecalibrateActive = false;
                                liveStatus = "";
                            }
                        }
                    }
                }
                else
                {
                    lock (StateLock)
                    {
                        if (activeProcessKey == processKey)
                        {
                            directEtwTid = etwResult.ThreadId;
                            directEtwReason = "受限句柄模式，本局实时定位";
                            forceRecalibrateActive = false;
                            liveStatus = "";
                        }
                    }
                }
                return;
            }

            string tier3Reason = etwResult.Status == EtwStatus.AccessDenied
                ? "新版本 " + verText + "：未以管理员运行，正在通过三特征复核出帧线程（约 3 秒）…"
                : "新版本 " + verText + "：正在通过三特征复核出帧线程（约 3 秒）…";
            SetLiveStatusIfActive(processKey, tier3Reason);

            long entryRva;
            try
            {
                entryRva = ReadEntryPointRva(exePath);
            }
            catch (Exception ex)
            {
                lock (StateLock)
                {
                    if (activeProcessKey == processKey)
                    {
                        mismatchMessage = "未绑定：无法解析入口地址（" + ex.Message + "）。";
                        forceRecalibrateActive = false;
                    }
                }
                return;
            }

            int entryTid;
            string entryDetail;
            if (!TryFindUniqueEntryThread(pid, entryRva, out entryTid, out entryDetail))
            {
                if (entryDetail == "denied")
                {
                    lock (StateLock)
                    {
                        if (activeProcessKey == processKey)
                        {
                            mismatchMessage = IsElevated()
                                ? "绑定失败：被反作弊/系统拦截（线程读取拒绝访问），预读仍可用。"
                                : "未找到目标线程；部分线程无法读取，尝试管理员运行。";
                            forceRecalibrateActive = false;
                        }
                    }
                }
                else
                {
                    ScheduleRetry(processKey, "新版本 " + verText + "：" + entryDetail + "，稍后自动重试…");
                }
                return;
            }

            BehaviorVerificationResult behavior = BehavioralFrameVerifier.Verify(
                pid,
                entryTid,
                BehaviorRounds,
                BehaviorSampleMs,
                BehaviorMinCpuMs,
                BehaviorDominanceRatio,
                MinWindowWidth,
                MinWindowHeight,
                cancel);

            if (cancel.IsCancellationRequested || behavior.Status == BehaviorStatus.Cancelled || behavior.Status == BehaviorStatus.ProcessExited)
                return;

            if (behavior.Status == BehaviorStatus.Verified)
            {
                store.Save(new VerifiedBuildRecord
                {
                    Version = version,
                    Sha256 = sha256,
                    ModuleName = GameResources.Executable,
                    StartRva = entryRva,
                    Source = "behavior",
                    VerifiedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
                });
                lock (StateLock)
                {
                    if (activeProcessKey == processKey)
                    {
                        forceRecalibrateActive = false;
                        liveStatus = "";
                    }
                }
            }
            else if (behavior.Status == BehaviorStatus.Mismatch)
            {
                lock (StateLock)
                {
                    if (activeProcessKey == processKey)
                    {
                        mismatchMessage = "未绑定：" + behavior.Detail + "，游戏线程架构可能已变化（" + verText + "）。";
                        forceRecalibrateActive = false;
                        liveStatus = "";
                    }
                }
            }
            else if (behavior.Status == BehaviorStatus.AccessDenied)
            {
                lock (StateLock)
                {
                    if (activeProcessKey == processKey)
                    {
                        mismatchMessage = IsElevated()
                            ? "绑定失败：被反作弊/系统拦截（线程读取拒绝访问），预读仍可用。"
                            : "未完成三特征复核：无法读取游戏线程时间，请尝试管理员运行。";
                        forceRecalibrateActive = false;
                    }
                }
            }
            else
            {
                ScheduleRetry(processKey, "新版本 " + verText + "：未检测到活跃渲染画面，将在几秒后自动重试标定…");
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            ScheduleRetry(processKey, "自动标定异常（" + ex.Message + "），稍后重试…");
        }
    }

    private static void StartSilentEtwUpgrade(
        string processKey,
        int pid,
        DateTime startUtc,
        string gameDirectory,
        string version,
        string sha256)
    {
        CancellationToken token;
        lock (StateLock)
        {
            if (activeProcessKey != processKey || etwUpgradeInFlight || etwUpgradeAttempted) return;
            if (calibCts == null) calibCts = new CancellationTokenSource();
            token = calibCts.Token;
            etwUpgradeAttempted = true;
            etwUpgradeInFlight = true;
        }

        Task.Run(delegate
        {
            try
            {
                DateTime startLocal = startUtc.ToLocalTime();
                while (!token.IsCancellationRequested)
                {
                    if (!IsTargetProcessAlive(pid, startUtc)) return;
                    if (BehavioralFrameVerifier.IsGameLoopReady(gameDirectory, startLocal)) break;
                    if ((DateTime.UtcNow - startUtc).TotalMilliseconds >= ReadyFallbackMs) break;
                    token.WaitHandle.WaitOne(500);
                }
                if (token.IsCancellationRequested || !IsTargetProcessAlive(pid, startUtc)) return;

                EtwCalibrationResult etw = CapturePresent(pid, EtwDurationMs, token);
                if (token.IsCancellationRequested || etw.Status != EtwStatus.Succeeded || etw.ThreadId == 0) return;

                string modName;
                long rva;
                bool unique;
                if (TryResolveUniqueThreadStart(pid, etw.ThreadId, out modName, out rva, out unique) && unique)
                {
                    new VerifiedBuildStore(StorePath).Save(new VerifiedBuildRecord
                    {
                        Version = version,
                        Sha256 = sha256,
                        ModuleName = modName,
                        StartRva = rva,
                        Source = "etw",
                        VerifiedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
                    });
                }
            }
            catch (Exception) { }
            finally
            {
                lock (StateLock)
                {
                    if (activeProcessKey == processKey) etwUpgradeInFlight = false;
                }
            }
        });
    }

    private static EtwCalibrationResult CapturePresent(int pid, int maxDurationMs, CancellationToken cancel)
    {
#if TEST
        if (EtwCaptureOverride != null) return EtwCaptureOverride(pid, maxDurationMs, cancel);
#endif
        return DxgiEtwCalibrator.CapturePresentThread(pid, maxDurationMs, cancel);
    }

    private static void SetLiveStatusIfActive(string processKey, string message)
    {
        lock (StateLock)
        {
            if (activeProcessKey == processKey) liveStatus = message;
        }
    }

    private static void ScheduleRetry(string processKey, string message)
    {
        lock (StateLock)
        {
            if (activeProcessKey != processKey) return;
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

    private static bool TryResolveUniqueThreadStart(int pid, int tid, out string moduleName, out long rva, out bool unique)
    {
        moduleName = null;
        rva = 0;
        unique = false;
#if TEST
        if (SimulateModuleAccessDenied) return false;
#endif

        long targetAddress;
        bool denied;
        if (!TryGetThreadStartAddress(pid, tid, out targetAddress, out denied) || targetAddress == 0)
            return false;

        try
        {
            using (Process game = Process.GetProcessById(pid))
            {
                if (!ResolveModuleAndRva(game, targetAddress, out moduleName, out rva))
                    return false;

                int count = 0;
                foreach (ProcessThread item in game.Threads)
                {
                    using (item)
                    {
                        long addr;
                        bool d;
                        if (TryGetThreadStartAddress(pid, item.Id, out addr, out d) && addr == targetAddress)
                            count++;
                    }
                }
                unique = count == 1;
                return count >= 1;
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

    private static bool TryFindUniqueEntryThread(int pid, long entryRva, out int entryTid, out string detail)
    {
        entryTid = 0;
        detail = "";
        try
        {
            using (Process game = Process.GetProcessById(pid))
            {
                long targetAddress = game.MainModule.BaseAddress.ToInt64() + entryRva;
                var candidates = new List<int>();
                int denied = 0;
                foreach (ProcessThread item in game.Threads)
                {
                    using (item)
                    {
                        long addr;
                        bool d;
                        if (TryGetThreadStartAddress(pid, item.Id, out addr, out d))
                        {
                            if (addr == targetAddress) candidates.Add(item.Id);
                        }
                        else if (d)
                        {
                            denied++;
                        }
                    }
                }
                if (candidates.Count == 1)
                {
                    entryTid = candidates[0];
                    return true;
                }
                if (candidates.Count == 0)
                {
                    detail = denied > 0 ? "denied" : "等待匹配的入口线程出现";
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
            detail = ex.NativeErrorCode == 5 ? "denied" : ex.Message;
            return false;
        }
    }

    private static bool TryGetThreadStartAddress(int pid, int tid, out long startAddress, out bool accessDenied)
    {
        startAddress = 0;
        accessDenied = false;
        IntPtr h = OpenThread(ThreadQueryInformation, false, (uint)tid);
        if (h == IntPtr.Zero)
        {
            if (Marshal.GetLastWin32Error() == 5) accessDenied = true;
            return false;
        }
        try
        {
            if (GetProcessIdOfThread(h) != (uint)pid) return false;
            IntPtr addr;
            int length;
            if (NtQueryInformationThread(h, 9, out addr, IntPtr.Size, out length) != 0) return false;
            startAddress = addr.ToInt64();
            return true;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    private static bool BindAndPrioritizeThread(int pid, int tid, long expectedStartAddress, int cpu, bool boostPriority, out string denyStage)
    {
        denyStage = null;
        bool limitedHandle = false;
        IntPtr thread = IntPtr.Zero;
        int err = 0;

#if TEST
        bool skipFull = SimulateFullOpenThreadDenied || SimulateAllOpenThreadDenied;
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
            bool skipLimited = SimulateAllOpenThreadDenied;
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
            if (GetProcessIdOfThread(thread) != (uint)pid) return false;
            if (expectedStartAddress != 0 && !limitedHandle)
            {
                IntPtr addr;
                int length;
                if (NtQueryInformationThread(thread, 9, out addr, IntPtr.Size, out length) != 0 || addr.ToInt64() != expectedStartAddress)
                    return false;
            }
            if (SetThreadAffinityMask(thread, new UIntPtr(1UL << cpu)) == UIntPtr.Zero)
            {
                int affErr = Marshal.GetLastWin32Error();
                if (affErr == 5)
                {
                    denyStage = "SetAffinity";
                    return false;
                }
                throw new Win32Exception(affErr);
            }
            SetThreadPriority(thread, boostPriority ? ThreadPriorityAboveNormal : ThreadPriorityNormal);
            return true;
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

    private static string BoostSuffix(bool boostPriority)
    {
        return boostPriority ? " · 优先级：高于正常" : "";
    }

    private static string FormatBoundStatus(int tid, int cpu, string source, bool boostPriority)
    {
        string badge;
        if (string.Equals(source, "wpr", StringComparison.OrdinalIgnoreCase)) badge = "WPR 已验证";
        else if (string.Equals(source, "etw", StringComparison.OrdinalIgnoreCase)) badge = "ETW 自动验证";
        else badge = "三特征复核";
        return "已绑定出帧线程 " + tid + " 至 CPU " + cpu + "（" + badge + BoostSuffix(boostPriority) + "）。";
    }
}
