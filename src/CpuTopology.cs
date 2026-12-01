using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

internal sealed class CpuCoreDescriptor
{
    internal byte EfficiencyClass;
    internal byte Flags;
    internal ulong Group0Mask;
}

internal sealed class CpuCacheDescriptor
{
    internal byte Level;
    internal uint CacheSizeBytes;
    internal ulong Group0Mask;
}

internal sealed class CpuChoice
{
    internal int Index;
    internal int CoreIndex;
    internal byte EfficiencyClass;
    internal bool IsHybrid;
    internal bool IsPerformanceCore;
    internal bool IsSmtSibling;
    internal uint L3CacheBytes;
    internal bool HasLargeL3;
    internal string Label;

    public override string ToString()
    {
        return Label;
    }
}

internal sealed class CpuTopologyInfo
{
    internal CpuChoice[] Choices;
    internal int RecommendedCore;
    internal int Group0ProcessorCount;
    internal int PhysicalCoreCount;
    internal string Summary;

    internal bool ContainsCore(int coreIndex)
    {
        if (Choices == null) return false;
        for (int i = 0; i < Choices.Length; i++)
        {
            if (Choices[i].Index == coreIndex) return true;
        }
        return false;
    }
}

internal static class CpuTopology
{
    private const int RelationProcessorCore = 0;
    private const int RelationCache = 2;
    private const int ErrorInsufficientBuffer = 122;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetLogicalProcessorInformationEx(int relationshipType, IntPtr buffer, ref uint returnLength);

    internal static CpuTopologyInfo Detect()
    {
        try
        {
            List<CpuCoreDescriptor> cores = QueryCores();
            List<CpuCacheDescriptor> caches = QueryCaches();
            if (cores.Count > 0)
            {
                CpuTopologyInfo info = Build(cores, caches);
                if (info.Choices != null && info.Choices.Length > 0) return info;
            }
        }
        catch (Exception) { }

        return BuildFallback();
    }

    private static CpuTopologyInfo BuildFallback()
    {
        int count = Math.Min(Environment.ProcessorCount, 64);
        if (count < 1) count = 1;
        var cores = new List<CpuCoreDescriptor>(count);
        for (int i = 0; i < count; i++)
        {
            cores.Add(new CpuCoreDescriptor
            {
                EfficiencyClass = 0,
                Flags = 0,
                Group0Mask = 1UL << i
            });
        }
        return Build(cores, new List<CpuCacheDescriptor>());
    }

    private static byte[] QueryRawRelationship(int relationshipType)
    {
        uint len = 0;
        GetLogicalProcessorInformationEx(relationshipType, IntPtr.Zero, ref len);
        if (len == 0 || Marshal.GetLastWin32Error() != ErrorInsufficientBuffer) return null;

        IntPtr buf = Marshal.AllocHGlobal((int)len);
        try
        {
            if (!GetLogicalProcessorInformationEx(relationshipType, buf, ref len)) return null;
            byte[] data = new byte[len];
            Marshal.Copy(buf, data, 0, (int)len);
            return data;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static List<CpuCoreDescriptor> QueryCores()
    {
        var result = new List<CpuCoreDescriptor>();
        byte[] data = QueryRawRelationship(RelationProcessorCore);
        if (data == null || data.Length < 48) return result;

        int offset = 0;
        while (offset + 32 <= data.Length)
        {
            int rel = BitConverter.ToInt32(data, offset);
            int size = BitConverter.ToInt32(data, offset + 4);
            if (size <= 0 || offset + size > data.Length) break;

            if (rel == RelationProcessorCore && offset + 48 <= offset + size)
            {
                byte flags = data[offset + 8];
                byte eff = data[offset + 9];
                ushort groupCount = BitConverter.ToUInt16(data, offset + 30);
                ulong group0Mask = 0;
                for (int g = 0; g < groupCount; g++)
                {
                    int entryOffset = offset + 32 + g * 16;
                    if (entryOffset + 16 > offset + size) break;
                    ulong mask = BitConverter.ToUInt64(data, entryOffset);
                    ushort group = BitConverter.ToUInt16(data, entryOffset + 8);
                    if (group == 0) group0Mask |= mask;
                }
                if (group0Mask != 0)
                {
                    result.Add(new CpuCoreDescriptor
                    {
                        Flags = flags,
                        EfficiencyClass = eff,
                        Group0Mask = group0Mask
                    });
                }
            }
            offset += size;
        }
        return result;
    }

    private static List<CpuCacheDescriptor> QueryCaches()
    {
        var result = new List<CpuCacheDescriptor>();
        byte[] data = QueryRawRelationship(RelationCache);
        if (data == null || data.Length < 56) return result;

        int offset = 0;
        while (offset + 40 <= data.Length)
        {
            int rel = BitConverter.ToInt32(data, offset);
            int size = BitConverter.ToInt32(data, offset + 4);
            if (size <= 0 || offset + size > data.Length) break;

            if (rel == RelationCache && offset + 56 <= offset + size)
            {
                byte level = data[offset + 8];
                uint cacheSize = BitConverter.ToUInt32(data, offset + 12);
                ushort groupCount = BitConverter.ToUInt16(data, offset + 38);
                int count = groupCount == 0 ? 1 : groupCount;
                ulong group0Mask = 0;
                for (int g = 0; g < count; g++)
                {
                    int entryOffset = offset + 40 + g * 16;
                    if (entryOffset + 16 > offset + size) break;
                    ulong mask = BitConverter.ToUInt64(data, entryOffset);
                    ushort group = BitConverter.ToUInt16(data, entryOffset + 8);
                    if (group == 0) group0Mask |= mask;
                }
                if (level == 3 && cacheSize > 0 && group0Mask != 0)
                {
                    result.Add(new CpuCacheDescriptor
                    {
                        Level = level,
                        CacheSizeBytes = cacheSize,
                        Group0Mask = group0Mask
                    });
                }
            }
            offset += size;
        }
        return result;
    }

    internal static CpuTopologyInfo Build(IList<CpuCoreDescriptor> cores, IList<CpuCacheDescriptor> caches)
    {
        var list = new List<CpuChoice>();
        var coreEffByLp = new Dictionary<int, byte>();
        var coreIdxByLp = new Dictionary<int, int>();
        var smtByLp = new Dictionary<int, bool>();
        var l3ByLp = new Dictionary<int, uint>();

        int physicalCoreCount = 0;
        byte minEff = 255;
        byte maxEff = 0;
        bool hasSmt = false;
        int maxLpIndex = -1;

        for (int c = 0; c < cores.Count; c++)
        {
            CpuCoreDescriptor core = cores[c];
            if (core == null || core.Group0Mask == 0) continue;
            int coreIndex = physicalCoreCount++;
            if (core.EfficiencyClass < minEff) minEff = core.EfficiencyClass;
            if (core.EfficiencyClass > maxEff) maxEff = core.EfficiencyClass;

            bool firstInCore = true;
            for (int bit = 0; bit < 64; bit++)
            {
                if ((core.Group0Mask & (1UL << bit)) == 0) continue;
                coreEffByLp[bit] = core.EfficiencyClass;
                coreIdxByLp[bit] = coreIndex;
                bool sibling = !firstInCore;
                smtByLp[bit] = sibling;
                if (sibling) hasSmt = true;
                firstInCore = false;
                if (bit > maxLpIndex) maxLpIndex = bit;
            }
        }

        if (physicalCoreCount == 0)
        {
            return BuildFallback();
        }

        if (caches != null)
        {
            for (int i = 0; i < caches.Count; i++)
            {
                CpuCacheDescriptor cache = caches[i];
                if (cache == null || cache.Level != 3 || cache.CacheSizeBytes == 0 || cache.Group0Mask == 0) continue;
                for (int bit = 0; bit < 64; bit++)
                {
                    if ((cache.Group0Mask & (1UL << bit)) == 0) continue;
                    uint existing;
                    if (!l3ByLp.TryGetValue(bit, out existing) || cache.CacheSizeBytes > existing)
                        l3ByLp[bit] = cache.CacheSizeBytes;
                }
            }
        }

        uint minL3 = uint.MaxValue;
        uint maxL3 = 0;
        foreach (KeyValuePair<int, byte> kv in coreEffByLp)
        {
            uint l3;
            l3ByLp.TryGetValue(kv.Key, out l3);
            if (l3 > 0)
            {
                if (l3 < minL3) minL3 = l3;
                if (l3 > maxL3) maxL3 = l3;
            }
        }
        bool isHybrid = maxEff > minEff;
        bool hasMixedL3 = maxL3 > minL3 && minL3 > 0 && minL3 != uint.MaxValue;

        foreach (KeyValuePair<int, byte> kv in coreEffByLp)
        {
            int lp = kv.Key;
            byte eff = kv.Value;
            bool sibling = smtByLp[lp];
            uint l3;
            l3ByLp.TryGetValue(lp, out l3);
            bool isPerf = isHybrid ? (eff == maxEff) : true;
            bool isLargeL3 = hasMixedL3 && l3 == maxL3;

            string label;
            if (isHybrid)
            {
                if (eff == maxEff)
                    label = sibling ? "CPU " + lp + " · P核(超线程)" : "CPU " + lp + " · P核";
                else if (eff == minEff)
                    label = sibling ? "CPU " + lp + " · E核(超线程)" : "CPU " + lp + " · E核";
                else
                    label = sibling ? "CPU " + lp + " · 能效核(超线程)" : "CPU " + lp + " · 能效核";
            }
            else if (hasMixedL3)
            {
                if (isLargeL3)
                {
                    uint mb = maxL3 / (1024u * 1024u);
                    label = sibling ? "CPU " + lp + " · 大缓存(超线程)" : "CPU " + lp + " · 大缓存(" + mb + "MB)";
                }
                else
                {
                    label = sibling ? "CPU " + lp + " · 超线程" : "CPU " + lp + " · 物理核";
                }
            }
            else if (hasSmt)
            {
                label = sibling ? "CPU " + lp + " · 超线程" : "CPU " + lp + " · 物理核";
            }
            else
            {
                label = "CPU " + lp;
            }

            list.Add(new CpuChoice
            {
                Index = lp,
                CoreIndex = coreIdxByLp[lp],
                EfficiencyClass = eff,
                IsHybrid = isHybrid,
                IsPerformanceCore = isPerf,
                IsSmtSibling = sibling,
                L3CacheBytes = l3,
                HasLargeL3 = isLargeL3,
                Label = label
            });
        }

        list.Sort(delegate(CpuChoice a, CpuChoice b)
        {
            int cmp = b.EfficiencyClass.CompareTo(a.EfficiencyClass);
            if (cmp != 0) return cmp;
            cmp = b.L3CacheBytes.CompareTo(a.L3CacheBytes);
            if (cmp != 0) return cmp;
            cmp = a.IsSmtSibling.CompareTo(b.IsSmtSibling);
            if (cmp != 0) return cmp;
            cmp = (a.Index == 0).CompareTo(b.Index == 0);
            if (cmp != 0) return cmp;
            return b.Index.CompareTo(a.Index);
        });

        string summary;
        if (isHybrid)
        {
            int pCores = 0;
            int eCores = 0;
            for (int c = 0; c < cores.Count; c++)
            {
                if (cores[c] == null || cores[c].Group0Mask == 0) continue;
                if (cores[c].EfficiencyClass == maxEff) pCores++;
                else eCores++;
            }
            summary = pCores + "P+" + eCores + "E · " + list.Count + "线程";
        }
        else if (hasMixedL3)
        {
            uint mb = maxL3 / (1024u * 1024u);
            summary = physicalCoreCount + "核 " + list.Count + "线程 · 含" + mb + "MB缓存";
        }
        else
        {
            summary = physicalCoreCount + "核 " + list.Count + "线程";
        }

        return new CpuTopologyInfo
        {
            Choices = list.ToArray(),
            RecommendedCore = list[0].Index,
            Group0ProcessorCount = Math.Max(maxLpIndex + 1, list.Count),
            PhysicalCoreCount = physicalCoreCount,
            Summary = summary
        };
    }
}
