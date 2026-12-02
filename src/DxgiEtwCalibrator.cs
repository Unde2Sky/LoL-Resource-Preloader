using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;

internal enum EtwStatus
{
    Succeeded,
    AccessDenied,
    NoEvents,
    Ambiguous,
    Cancelled,
    Error
}

internal sealed class EtwCalibrationResult
{
    internal EtwStatus Status;
    internal int ThreadId;
    internal int EventCount;
    internal double Share;
    internal string ProviderUsed;
    internal int ErrorCode;
    internal long FirstEventFileTimeUtc;
    internal long LastEventFileTimeUtc;
}

internal static class DxgiEtwCalibrator
{
    internal const string SessionName = "LoLResourcePreloader_DxgiCalib";

    private static readonly object SessionLock = new object();
    private static readonly object ActiveSessionLock = new object();
    private static readonly int CurrentProcessId = Process.GetCurrentProcess().Id;
    private static long sessionSequence;
    private static ulong activeSessionHandle;
    private static bool activeSessionRunning;
    private static readonly Guid DxgiProvider = new Guid("CA11C036-0102-4A2D-A6AD-F03CFED5D3C9");

#if TEST
    internal static Action OnSessionLockAcquired = null;
    internal static Action<string> OnSessionNameBuilt = null;
    internal static ManualResetEventSlim HoldInFinallyBeforeStop = null;
    internal static ManualResetEventSlim SimulateHungConsumerGate = null;
    internal static int ConsumerJoinFirstMs = 1500;
    internal static int ConsumerJoinSecondMs = 1000;
    internal static int ConsumerCleanupCount = 0;
    internal static int ImmediateStopCalls = 0;
    internal static bool SimulateActiveSessionForStopTest = false;
#endif
    private static readonly Guid DxgKrnlProvider = new Guid("802EC45A-1E99-4B83-9920-87C98277BA9D");

    private const ulong DxgiKeywordEvents = 0x0000000000000002UL;
    private const ulong DxgKrnlKeywordPresent = 0x0000000008000000UL;
    private const ushort DxgiPresentStartEventId = 42;
    private const ushort DxgiPresentMpoStartEventId = 55;
    private const ushort DxgKrnlPresentEventId = 184;

    private const uint ErrorSuccess = 0;
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorTimeout = 1460;
    private const uint WnodeFlagTracedGuid = 0x00020000;
    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint EventTraceControlStop = 1;
    private const uint EventControlCodeEnableProvider = 1;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const ulong InvalidProcessTraceHandle = ulong.MaxValue;
    private const long InvalidProcessTraceHandleInt64 = -1L;

    [StructLayout(LayoutKind.Explicit, Size = 120)]
    private struct EventTraceProperties
    {
        [FieldOffset(0x00)] internal uint WnodeBufferSize;
        [FieldOffset(0x28)] internal uint WnodeClientContext;
        [FieldOffset(0x2C)] internal uint WnodeFlags;
        [FieldOffset(0x30)] internal uint BufferSize;
        [FieldOffset(0x34)] internal uint MinimumBuffers;
        [FieldOffset(0x38)] internal uint MaximumBuffers;
        [FieldOffset(0x40)] internal uint LogFileMode;
        [FieldOffset(0x44)] internal uint FlushTimer;
        [FieldOffset(0x70)] internal uint LogFileNameOffset;
        [FieldOffset(0x74)] internal uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Explicit, Size = 448)]
    private struct EventTraceLogfileW
    {
        [FieldOffset(0x00)] internal IntPtr LogFileName;
        [FieldOffset(0x08)] internal IntPtr LoggerName;
        [FieldOffset(0x1C)] internal uint ProcessTraceMode;
        [FieldOffset(0x190)] internal IntPtr BufferCallback;
        [FieldOffset(0x1A8)] internal IntPtr EventRecordCallback;
        [FieldOffset(0x1B8)] internal IntPtr Context;
    }

    [StructLayout(LayoutKind.Explicit, Size = 80)]
    private struct EventHeader
    {
        [FieldOffset(0x08)] internal uint ThreadId;
        [FieldOffset(0x0C)] internal uint ProcessId;
        [FieldOffset(0x10)] internal long TimeStamp;
        [FieldOffset(0x18)] internal Guid ProviderId;
        [FieldOffset(0x28)] internal ushort EventId;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint BufferCallbackDelegate(IntPtr logfile);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void EventRecordCallbackDelegate(IntPtr eventRecord);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint StartTraceW(out ulong sessionHandle, string sessionName, IntPtr properties);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ControlTraceW(ulong sessionHandle, string sessionName, IntPtr properties, uint controlCode);

    [DllImport("advapi32.dll")]
    private static extern uint EnableTraceEx2(
        ulong traceHandle,
        ref Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        IntPtr enableParameters);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ulong OpenTraceW(ref EventTraceLogfileW logfile);

    [DllImport("advapi32.dll")]
    private static extern uint ProcessTrace(ulong[] handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

    [DllImport("advapi32.dll")]
    private static extern uint CloseTrace(ulong traceHandle);

    internal static int EventTracePropertiesSize() { return Marshal.SizeOf(typeof(EventTraceProperties)); }
    internal static int EventTraceLogfileSize() { return Marshal.SizeOf(typeof(EventTraceLogfileW)); }
    internal static int EventHeaderSize() { return Marshal.SizeOf(typeof(EventHeader)); }
    internal static int OffsetOfLogfileLoggerName() { return (int)Marshal.OffsetOf(typeof(EventTraceLogfileW), "LoggerName"); }
    internal static int OffsetOfLogfileProcessMode() { return (int)Marshal.OffsetOf(typeof(EventTraceLogfileW), "ProcessTraceMode"); }
    internal static int OffsetOfLogfileBufferCallback() { return (int)Marshal.OffsetOf(typeof(EventTraceLogfileW), "BufferCallback"); }
    internal static int OffsetOfLogfileEventCallback() { return (int)Marshal.OffsetOf(typeof(EventTraceLogfileW), "EventRecordCallback"); }
    internal static int OffsetOfLogfileContext() { return (int)Marshal.OffsetOf(typeof(EventTraceLogfileW), "Context"); }
    internal static int OffsetOfHeaderThreadId() { return (int)Marshal.OffsetOf(typeof(EventHeader), "ThreadId"); }
    internal static int OffsetOfHeaderProcessId() { return (int)Marshal.OffsetOf(typeof(EventHeader), "ProcessId"); }
    internal static int OffsetOfHeaderProviderId() { return (int)Marshal.OffsetOf(typeof(EventHeader), "ProviderId"); }
    internal static int OffsetOfHeaderEventId() { return (int)Marshal.OffsetOf(typeof(EventHeader), "EventId"); }

    internal static string BuildUniqueSessionName()
    {
        long seq = Interlocked.Increment(ref sessionSequence);
        return SessionName + "_" +
            CurrentProcessId.ToString(CultureInfo.InvariantCulture) + "_" +
            seq.ToString(CultureInfo.InvariantCulture);
    }

    internal static EtwCalibrationResult SelectDominantPresentThread(
        IDictionary<int, int> dxgiCounts,
        IDictionary<int, int> dxgkCounts,
        int minSamples,
        double minShare)
    {
        EtwCalibrationResult dxgi = EvaluateCounts(dxgiCounts, "DXGI", minSamples, minShare);
        if (dxgi.Status == EtwStatus.Succeeded) return dxgi;
        EtwCalibrationResult dxgk = EvaluateCounts(dxgkCounts, "DxgKrnl", minSamples, minShare);
        if (dxgk.Status == EtwStatus.Succeeded) return dxgk;
        if (dxgi.Status == EtwStatus.Ambiguous) return dxgi;
        if (dxgk.Status == EtwStatus.Ambiguous) return dxgk;
        return new EtwCalibrationResult { Status = EtwStatus.NoEvents };
    }

    private static EtwCalibrationResult EvaluateCounts(
        IDictionary<int, int> counts,
        string providerName,
        int minSamples,
        double minShare)
    {
        if (counts == null || counts.Count == 0)
            return new EtwCalibrationResult { Status = EtwStatus.NoEvents, ProviderUsed = providerName };

        int total = 0;
        int bestTid = 0;
        int bestCount = 0;
        foreach (KeyValuePair<int, int> kv in counts)
        {
            if (kv.Value <= 0) continue;
            total += kv.Value;
            if (kv.Value > bestCount)
            {
                bestCount = kv.Value;
                bestTid = kv.Key;
            }
        }
        if (total == 0)
            return new EtwCalibrationResult { Status = EtwStatus.NoEvents, ProviderUsed = providerName };

        double share = (double)bestCount / total;
        if (bestTid != 0 && bestCount >= minSamples && share >= minShare)
        {
            return new EtwCalibrationResult
            {
                Status = EtwStatus.Succeeded,
                ThreadId = bestTid,
                EventCount = bestCount,
                Share = share,
                ProviderUsed = providerName
            };
        }
        return new EtwCalibrationResult
        {
            Status = EtwStatus.Ambiguous,
            ThreadId = bestTid,
            EventCount = bestCount,
            Share = share,
            ProviderUsed = providerName
        };
    }

    private static IntPtr AllocTracePropertiesBuffer(out int totalSize)
    {
        int structSize = Marshal.SizeOf(typeof(EventTraceProperties));
        totalSize = structSize + 512;
        IntPtr buffer = Marshal.AllocHGlobal(totalSize);
        ZeroMemory(buffer, totalSize);
        var props = new EventTraceProperties
        {
            WnodeBufferSize = (uint)totalSize,
            WnodeClientContext = 2,
            WnodeFlags = WnodeFlagTracedGuid,
            BufferSize = 64,
            MinimumBuffers = 4,
            MaximumBuffers = 16,
            LogFileMode = EventTraceRealTimeMode,
            FlushTimer = 1,
            LoggerNameOffset = (uint)structSize
        };
        Marshal.StructureToPtr(props, buffer, false);
        return buffer;
    }

    private static void ZeroMemory(IntPtr ptr, int bytes)
    {
        for (int i = 0; i < bytes; i++) Marshal.WriteByte(ptr, i, 0);
    }

    private sealed class CaptureState
    {
        internal volatile bool StopRequested;
    }

    private sealed class ConsumerContext
    {
        internal BufferCallbackDelegate BufferCb;
        internal EventRecordCallbackDelegate EventCb;
        internal IntPtr LoggerNamePtr;
        internal long TraceHandleForClose = InvalidProcessTraceHandleInt64;
        internal ulong InitialTraceHandle = InvalidProcessTraceHandle;
        internal Dictionary<int, int> DxgiCounts;
        internal Dictionary<int, int> DxgkCounts;
        internal Dictionary<int, long> DxgiFirstUtc;
        internal Dictionary<int, long> DxgiLastUtc;
        internal Dictionary<int, long> DxgkFirstUtc;
        internal Dictionary<int, long> DxgkLastUtc;
    }

    internal static unsafe EtwCalibrationResult CapturePresentThread(int pid, int maxDurationMs, CancellationToken cancel)
    {
        if (cancel.IsCancellationRequested)
            return new EtwCalibrationResult { Status = EtwStatus.Cancelled };

        bool sessionLockTaken = false;
        try
        {
            while (!cancel.IsCancellationRequested)
            {
                Monitor.TryEnter(SessionLock, 50, ref sessionLockTaken);
                if (sessionLockTaken) break;
            }
            if (!sessionLockTaken || cancel.IsCancellationRequested)
                return new EtwCalibrationResult { Status = EtwStatus.Cancelled };

#if TEST
            Action acquiredHook = OnSessionLockAcquired;
            if (acquiredHook != null) acquiredHook();
#endif

            string activeSessionName = BuildUniqueSessionName();
#if TEST
            Action<string> nameHook = OnSessionNameBuilt;
            if (nameHook != null) nameHook(activeSessionName);
#endif

            int propsSize;
            IntPtr startProps = AllocTracePropertiesBuffer(out propsSize);
            IntPtr stopProps = Marshal.AllocHGlobal(propsSize);
            ZeroMemory(stopProps, propsSize);
            Marshal.WriteInt32(stopProps, 0, propsSize);

            IntPtr loggerNamePtr = IntPtr.Zero;
            ulong sessionHandle = 0;
            bool sessionStarted = false;
            ulong traceHandle = InvalidProcessTraceHandle;

            var dxgiCounts = new Dictionary<int, int>();
            var dxgkCounts = new Dictionary<int, int>();
            var dxgiFirstUtc = new Dictionary<int, long>();
            var dxgiLastUtc = new Dictionary<int, long>();
            var dxgkFirstUtc = new Dictionary<int, long>();
            var dxgkLastUtc = new Dictionary<int, long>();
            int dxgiTotal = 0;
            int dxgkTotal = 0;
            var state = new CaptureState();

            BufferCallbackDelegate bufferCb = delegate(IntPtr logfile)
            {
                return state.StopRequested ? 0u : 1u;
            };

            EventRecordCallbackDelegate eventCb = delegate(IntPtr recordPtr)
            {
                if (state.StopRequested || recordPtr == IntPtr.Zero) return;
                EventHeader* header = (EventHeader*)recordPtr;
                if (header->ProcessId != (uint)pid) return;
                int tid = unchecked((int)header->ThreadId);
                if (tid == 0) return;

                long ts = header->TimeStamp > 0 ? header->TimeStamp : DateTime.UtcNow.ToFileTimeUtc();

                if (header->ProviderId == DxgiProvider)
                {
                    ushort id = header->EventId;
                    if (id == DxgiPresentStartEventId || id == DxgiPresentMpoStartEventId)
                    {
                        int cur;
                        dxgiCounts.TryGetValue(tid, out cur);
                        cur++;
                        dxgiCounts[tid] = cur;
                        RecordTimestampRange(dxgiFirstUtc, dxgiLastUtc, tid, ts);
                        dxgiTotal++;
                        if (cur >= 120 && (double)cur / dxgiTotal >= 0.80) state.StopRequested = true;
                    }
                }
                else if (header->ProviderId == DxgKrnlProvider)
                {
                    if (header->EventId == DxgKrnlPresentEventId)
                    {
                        int cur;
                        dxgkCounts.TryGetValue(tid, out cur);
                        cur++;
                        dxgkCounts[tid] = cur;
                        RecordTimestampRange(dxgkFirstUtc, dxgkLastUtc, tid, ts);
                        dxgkTotal++;
                        if (dxgiTotal == 0 && cur >= 120 && (double)cur / dxgkTotal >= 0.80) state.StopRequested = true;
                    }
                }
            };

            ConsumerContext consumerCtx = null;
            Thread processThread = null;
            bool consumerThreadStarted = false;
            bool consumerExitedCleanly = true;

            try
            {
#if TEST
                ManualResetEventSlim hungGate = SimulateHungConsumerGate;
                if (hungGate != null)
                {
                    loggerNamePtr = Marshal.StringToHGlobalUni(activeSessionName);
                    consumerCtx = new ConsumerContext
                    {
                        BufferCb = bufferCb,
                        EventCb = eventCb,
                        LoggerNamePtr = loggerNamePtr,
                        InitialTraceHandle = InvalidProcessTraceHandle,
                        TraceHandleForClose = InvalidProcessTraceHandleInt64,
                        DxgiCounts = dxgiCounts,
                        DxgkCounts = dxgkCounts,
                        DxgiFirstUtc = dxgiFirstUtc,
                        DxgiLastUtc = dxgiLastUtc,
                        DxgkFirstUtc = dxgkFirstUtc,
                        DxgkLastUtc = dxgkLastUtc
                    };
                    loggerNamePtr = IntPtr.Zero;
                    processThread = new Thread(delegate()
                    {
                        try
                        {
                            hungGate.Wait(5000);
                        }
                        finally
                        {
                            GC.KeepAlive(consumerCtx.BufferCb);
                            GC.KeepAlive(consumerCtx.EventCb);
                            if (consumerCtx.LoggerNamePtr != IntPtr.Zero)
                            {
                                Marshal.FreeHGlobal(consumerCtx.LoggerNamePtr);
                                consumerCtx.LoggerNamePtr = IntPtr.Zero;
                            }
                            Interlocked.Increment(ref ConsumerCleanupCount);
                        }
                    });
                    processThread.IsBackground = true;
                    processThread.Start();
                    consumerThreadStarted = true;
                    var simClock = Stopwatch.StartNew();
                    while (!state.StopRequested && !cancel.IsCancellationRequested && simClock.ElapsedMilliseconds < maxDurationMs)
                    {
                        if (!processThread.IsAlive) break;
                        cancel.WaitHandle.WaitOne(20);
                    }
                }
                else
#endif
                {
                    uint startStatus = StartTraceW(out sessionHandle, activeSessionName, startProps);
                    if (startStatus == ErrorAccessDenied)
                        return new EtwCalibrationResult { Status = EtwStatus.AccessDenied, ErrorCode = (int)startStatus };
                    if (startStatus != ErrorSuccess)
                        return new EtwCalibrationResult { Status = EtwStatus.Error, ErrorCode = (int)startStatus };
                    sessionStarted = true;
                    lock (ActiveSessionLock)
                    {
                        activeSessionHandle = sessionHandle;
                        activeSessionRunning = true;
                    }

                    Guid dxgiGuid = DxgiProvider;
                    uint e1 = EnableTraceEx2(sessionHandle, ref dxgiGuid, EventControlCodeEnableProvider, 5, DxgiKeywordEvents, 0, 0, IntPtr.Zero);
                    Guid dxgkGuid = DxgKrnlProvider;
                    uint e2 = EnableTraceEx2(sessionHandle, ref dxgkGuid, EventControlCodeEnableProvider, 5, DxgKrnlKeywordPresent, 0, 0, IntPtr.Zero);

                    if (e1 == ErrorAccessDenied && e2 == ErrorAccessDenied)
                        return new EtwCalibrationResult { Status = EtwStatus.AccessDenied, ErrorCode = (int)ErrorAccessDenied };
                    if (e1 != ErrorSuccess && e2 != ErrorSuccess)
                        return new EtwCalibrationResult { Status = EtwStatus.Error, ErrorCode = (int)e1 };

                    loggerNamePtr = Marshal.StringToHGlobalUni(activeSessionName);
                    var logfile = new EventTraceLogfileW
                    {
                        LoggerName = loggerNamePtr,
                        ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord,
                        BufferCallback = Marshal.GetFunctionPointerForDelegate(bufferCb),
                        EventRecordCallback = Marshal.GetFunctionPointerForDelegate(eventCb),
                        Context = IntPtr.Zero
                    };

                    traceHandle = OpenTraceW(ref logfile);
                    if (traceHandle == InvalidProcessTraceHandle)
                    {
                        int err = Marshal.GetLastWin32Error();
                        return new EtwCalibrationResult
                        {
                            Status = err == ErrorAccessDenied ? EtwStatus.AccessDenied : EtwStatus.Error,
                            ErrorCode = err
                        };
                    }

                    // Transfer ownership of traceHandle, loggerNamePtr, and callback delegates
                    // to the consumer thread so native callbacks remain rooted until ProcessTrace exits.
                    consumerCtx = new ConsumerContext
                    {
                        BufferCb = bufferCb,
                        EventCb = eventCb,
                        LoggerNamePtr = loggerNamePtr,
                        InitialTraceHandle = traceHandle,
                        TraceHandleForClose = unchecked((long)traceHandle),
                        DxgiCounts = dxgiCounts,
                        DxgkCounts = dxgkCounts,
                        DxgiFirstUtc = dxgiFirstUtc,
                        DxgiLastUtc = dxgiLastUtc,
                        DxgkFirstUtc = dxgkFirstUtc,
                        DxgkLastUtc = dxgkLastUtc
                    };
                    loggerNamePtr = IntPtr.Zero;
                    traceHandle = InvalidProcessTraceHandle;

                    processThread = new Thread(delegate()
                    {
                        ulong[] handles = new[] { consumerCtx.InitialTraceHandle };
                        try
                        {
                            ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
                        }
                        finally
                        {
                            long h = Interlocked.Exchange(ref consumerCtx.TraceHandleForClose, InvalidProcessTraceHandleInt64);
                            if (h != InvalidProcessTraceHandleInt64)
                                CloseTrace(unchecked((ulong)h));
                            GC.KeepAlive(consumerCtx.BufferCb);
                            GC.KeepAlive(consumerCtx.EventCb);
                            if (consumerCtx.LoggerNamePtr != IntPtr.Zero)
                            {
                                Marshal.FreeHGlobal(consumerCtx.LoggerNamePtr);
                                consumerCtx.LoggerNamePtr = IntPtr.Zero;
                            }
#if TEST
                            Interlocked.Increment(ref ConsumerCleanupCount);
#endif
                        }
                    });
                    processThread.IsBackground = true;
                    processThread.Start();
                    consumerThreadStarted = true;

                    var clock = Stopwatch.StartNew();
                    while (!state.StopRequested && !cancel.IsCancellationRequested && clock.ElapsedMilliseconds < maxDurationMs)
                    {
                        if (!processThread.IsAlive) break;
                        cancel.WaitHandle.WaitOne(50);
                    }
                }
            }
            finally
            {
                state.StopRequested = true;
#if TEST
                ManualResetEventSlim holdGate = HoldInFinallyBeforeStop;
                if (holdGate != null) holdGate.Wait(2000);
#endif
                if (sessionStarted)
                {
                    bool shouldStop;
                    lock (ActiveSessionLock)
                    {
                        shouldStop = activeSessionRunning && activeSessionHandle == sessionHandle;
                        if (shouldStop)
                        {
                            activeSessionRunning = false;
                            activeSessionHandle = 0;
                        }
                    }
                    if (shouldStop)
                    {
                        ZeroMemory(stopProps, propsSize);
                        Marshal.WriteInt32(stopProps, 0, propsSize);
                        ControlTraceW(sessionHandle, null, stopProps, EventTraceControlStop);
                    }
                }
                if (consumerThreadStarted && processThread != null)
                {
#if TEST
                    int firstJoinMs = ConsumerJoinFirstMs;
                    int secondJoinMs = ConsumerJoinSecondMs;
#else
                    const int firstJoinMs = 1500;
                    const int secondJoinMs = 1000;
#endif
                    if (processThread.IsAlive && !processThread.Join(firstJoinMs))
                    {
                        if (consumerCtx != null)
                        {
                            long h = Interlocked.Exchange(ref consumerCtx.TraceHandleForClose, InvalidProcessTraceHandleInt64);
                            if (h != InvalidProcessTraceHandleInt64)
                                CloseTrace(unchecked((ulong)h));
                        }
                        if (!processThread.Join(secondJoinMs))
                            consumerExitedCleanly = false;
                    }
                }
                else
                {
                    if (consumerCtx != null)
                    {
                        long h = Interlocked.Exchange(ref consumerCtx.TraceHandleForClose, InvalidProcessTraceHandleInt64);
                        if (h != InvalidProcessTraceHandleInt64)
                            CloseTrace(unchecked((ulong)h));
                        if (consumerCtx.LoggerNamePtr != IntPtr.Zero)
                        {
                            Marshal.FreeHGlobal(consumerCtx.LoggerNamePtr);
                            consumerCtx.LoggerNamePtr = IntPtr.Zero;
                        }
                    }
                    if (traceHandle != InvalidProcessTraceHandle)
                    {
                        CloseTrace(traceHandle);
                        traceHandle = InvalidProcessTraceHandle;
                    }
                    if (loggerNamePtr != IntPtr.Zero)
                    {
                        Marshal.FreeHGlobal(loggerNamePtr);
                        loggerNamePtr = IntPtr.Zero;
                    }
                    GC.KeepAlive(bufferCb);
                    GC.KeepAlive(eventCb);
                }
                Marshal.FreeHGlobal(stopProps);
                Marshal.FreeHGlobal(startProps);
            }

            if (!consumerExitedCleanly)
            {
                return new EtwCalibrationResult
                {
                    Status = cancel.IsCancellationRequested ? EtwStatus.Cancelled : EtwStatus.Error,
                    ErrorCode = (int)ErrorTimeout
                };
            }

            if (cancel.IsCancellationRequested)
                return new EtwCalibrationResult { Status = EtwStatus.Cancelled };

            EtwCalibrationResult result = SelectDominantPresentThread(dxgiCounts, dxgkCounts, 30, 0.70);
            if (result.ThreadId != 0)
            {
                Dictionary<int, long> firstMap = string.Equals(result.ProviderUsed, "DxgKrnl", StringComparison.Ordinal) ? dxgkFirstUtc : dxgiFirstUtc;
                Dictionary<int, long> lastMap = string.Equals(result.ProviderUsed, "DxgKrnl", StringComparison.Ordinal) ? dxgkLastUtc : dxgiLastUtc;
                long firstTs;
                long lastTs;
                if (firstMap.TryGetValue(result.ThreadId, out firstTs)) result.FirstEventFileTimeUtc = firstTs;
                if (lastMap.TryGetValue(result.ThreadId, out lastTs)) result.LastEventFileTimeUtc = lastTs;
            }
            return result;
        }
        finally
        {
            if (sessionLockTaken) Monitor.Exit(SessionLock);
        }
    }

    internal static bool StopActiveSessionImmediate()
    {
#if TEST
        if (SimulateActiveSessionForStopTest)
        {
            SimulateActiveSessionForStopTest = false;
            Interlocked.Increment(ref ImmediateStopCalls);
            return true;
        }
#endif
        ulong h = 0;
        lock (ActiveSessionLock)
        {
            if (activeSessionRunning && activeSessionHandle != 0)
            {
                h = activeSessionHandle;
                activeSessionRunning = false;
                activeSessionHandle = 0;
            }
        }
        if (h == 0) return false;

        int propsSize;
        IntPtr stopProps = AllocTracePropertiesBuffer(out propsSize);
        try
        {
            ZeroMemory(stopProps, propsSize);
            Marshal.WriteInt32(stopProps, 0, propsSize);
            ControlTraceW(h, null, stopProps, EventTraceControlStop);
        }
        finally
        {
            Marshal.FreeHGlobal(stopProps);
        }
        return true;
    }

    private static void RecordTimestampRange(IDictionary<int, long> firstMap, IDictionary<int, long> lastMap, int tid, long ts)
    {
        long existingFirst;
        if (!firstMap.TryGetValue(tid, out existingFirst) || ts < existingFirst)
            firstMap[tid] = ts;
        long existingLast;
        if (!lastMap.TryGetValue(tid, out existingLast) || ts > existingLast)
            lastMap[tid] = ts;
    }
}
