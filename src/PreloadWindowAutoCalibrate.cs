using System;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("LoL 资源预读")]
[assembly: AssemblyDescription("检测英雄联盟对局并预读所选资源包")]
[assembly: AssemblyVersion("1.2.2.0")]

internal static class PreloadProgram
{
    [STAThread]
    internal static void Main()
    {
        DarkDwmHelper.EnableDpiAwareness();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using (var singleInstance = new Mutex(false, @"Local\LoLResourcePreloader"))
        {
            bool owns;
            try { owns = singleInstance.WaitOne(0); }
            catch (AbandonedMutexException) { owns = true; }
            if (!owns)
            {
                MessageBox.Show("预读工具已经打开。", "LoL 资源预读", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try { Application.Run(new PreloadWindow()); }
            finally { singleInstance.ReleaseMutex(); }
        }
    }
}

internal sealed class PreloadWindow : Form
{
    private readonly float dpiScale;
    private readonly TextBox directory = new TextBox { ReadOnly = true, TabStop = false, BorderStyle = BorderStyle.None };
    private readonly RoundedButton browse;
    private readonly DarkComboBox maps;
    private readonly ToggleSwitch shared;
    private readonly ToggleSwitch shaders;
    private readonly ToggleSwitch heroes;
    private readonly ToggleSwitch automatic;
    private readonly ToggleSwitch bindThread;
    private readonly ToggleSwitch boostPriority;
    private readonly RoundedButton recalibrate;
    private readonly DarkComboBox targetCore;
    private readonly BadgeLabel cpuSummary;
    private readonly StatusDotLabel affinityStatus;
    private readonly RoundedButton start;
    private readonly RoundedButton stop;
    private readonly GlowProgressBar progressBar = new GlowProgressBar();
    private readonly StatusDotLabel status;
    private readonly Label percentLabel;
    private readonly ToolTip toolTip = new ToolTip { InitialDelay = 350, ReshowDelay = 120, AutoPopDelay = 5000 };
    private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 500 };
    private readonly MatchWatcher watcher = new MatchWatcher();
    private readonly MinimizeToTray tray;
    private readonly AffinityPreferences affinityPreferences;
    private readonly CpuTopologyInfo cpuTopology = CpuTopology.Detect();
    private Image brandImage;
    private CancellationTokenSource running;
    private bool monitoring;
    private bool waitingPendingRestore;
    private string lastAutoMatch = "";
    private int pendingMatch;

    protected override CreateParams CreateParams
    {
        get
        {
            CreateParams cp = base.CreateParams;
            cp.ClassStyle |= 0x00020000; // CS_DROPSHADOW
            return cp;
        }
    }

    internal PreloadWindow()
    {
        using (Graphics g = CreateGraphics())
        {
            dpiScale = Math.Max(1.0f, Math.Min(2.5f, g.DpiX / 96f));
        }

        Text = "LoL 资源预读";
        try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application; }
        catch (Exception) { Icon = SystemIcons.Application; }
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.None;
        DoubleBuffered = true;
        Font = new Font("Microsoft YaHei UI", 9F);
        BackColor = ThemePalette.CanvasBg;
        ForeColor = ThemePalette.TextPrimary;
        FormBorderStyle = FormBorderStyle.None;
        MaximizeBox = false;
        ClientSize = new Size(S(760), S(640));

        browse = new RoundedButton(dpiScale, ButtonKind.Secondary) { Text = "浏览", Font = new Font("Microsoft YaHei UI", 9F) };
        maps = new DarkComboBox(dpiScale) { Font = new Font("Microsoft YaHei UI", 9F), ItemHeight = S(24) };
        shared = new ToggleSwitch(dpiScale) { Text = "共用地图资源", Checked = true, Font = new Font("Microsoft YaHei UI", 9F) };
        shaders = new ToggleSwitch(dpiScale) { Text = "着色器及 DX11 缓存文件", Checked = true, Font = new Font("Microsoft YaHei UI", 9F) };
        heroes = new ToggleSwitch(dpiScale) { Text = "自动识别本局英雄及中文资源", Checked = true, Font = new Font("Microsoft YaHei UI", 9F) };
        automatic = new ToggleSwitch(dpiScale) { Text = "检测到对局启动时自动预读", Checked = true, Font = new Font("Microsoft YaHei UI", 9F) };
        bindThread = new ToggleSwitch(dpiScale) { Text = "自动绑定出帧线程", Font = new Font("Microsoft YaHei UI", 9F) };
        boostPriority = new ToggleSwitch(dpiScale) { Text = "提升线程优先级（高于正常）", Font = new Font("Microsoft YaHei UI", 9F) };
        recalibrate = new RoundedButton(dpiScale, ButtonKind.Secondary) { Text = "重新标定", Font = new Font("Microsoft YaHei UI", 8.5F) };
        targetCore = new DarkComboBox(dpiScale) { Font = new Font("Microsoft YaHei UI", 9F), ItemHeight = S(24) };
        cpuSummary = new BadgeLabel(dpiScale) { Font = new Font("Microsoft YaHei UI", 8.2F, FontStyle.Bold) };
        affinityStatus = new StatusDotLabel(dpiScale) { InsetWell = true, Font = new Font("Microsoft YaHei UI", 8.2F), ForeColor = ThemePalette.TextSecondary };
        start = new RoundedButton(dpiScale, ButtonKind.Primary) { Text = "立即预读", Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold) };
        stop = new RoundedButton(dpiScale, ButtonKind.Danger) { Text = "停止", Font = new Font("Microsoft YaHei UI", 9F), Enabled = false };
        status = new StatusDotLabel(dpiScale) { InsetWell = false, Font = new Font("Microsoft YaHei UI", 9F), ForeColor = ThemePalette.TextSecondary };
        percentLabel = MakeLabel("就绪", 560, 14, 138, 20, 8.5F, FontStyle.Bold, ThemePalette.TextMuted, ContentAlignment.MiddleRight);

        directory.Text = "";
        maps.Items.AddRange(new object[] { "极地大乱斗（三张地图）", "召唤师峡谷", "同时预读峡谷和大乱斗（无需切换）" });
        maps.SelectedIndex = 2;
        if (cpuTopology.Choices != null && cpuTopology.Choices.Length > 0)
        {
            targetCore.Items.AddRange(cpuTopology.Choices);
            targetCore.SelectedIndex = 0;
        }

        // Header
        var header = new DarkHeaderPanel(dpiScale);
        Place(header, 0, 0, 760, 84);
        Controls.Add(header);

        brandImage = LoadBrandImage();
        var mark = new PictureBox { Image = brandImage, SizeMode = PictureBoxSizeMode.Zoom, BackColor = Color.Transparent };
        Place(mark, 24, 20, 44, 44);
        header.Controls.Add(mark);

        var titleLbl = MakeLabel("LoL 资源预读", 82, 16, 260, 28, 14.5F, FontStyle.Bold, Color.FromArgb(248, 250, 252));
        var subtitleLbl = MakeLabel("地图与英雄缓存预热 · 出帧线程智能锁定", 83, 46, 330, 22, 8.5F, FontStyle.Regular, Color.FromArgb(138, 155, 184));
        header.Controls.Add(titleLbl);
        header.Controls.Add(subtitleLbl);

        cpuSummary.Text = cpuTopology.Summary ?? "";
        Place(cpuSummary, 466, 28, 184, 28);
        header.Controls.Add(cpuSummary);

        var minBtn = new CaptionButton(dpiScale, CaptionButtonKind.Minimize);
        Place(minBtn, 668, 26, 36, 28);
        minBtn.Click += delegate { WindowState = FormWindowState.Minimized; };
        header.Controls.Add(minBtn);

        var closeBtn = new CaptionButton(dpiScale, CaptionButtonKind.Close);
        Place(closeBtn, 708, 26, 36, 28);
        closeBtn.Click += delegate { Close(); };
        header.Controls.Add(closeBtn);

        WireWindowDrag(mark);
        WireWindowDrag(titleLbl);
        WireWindowDrag(subtitleLbl);

        // Card 1: 游戏与地图
        var settings = new DarkCard(dpiScale, 12) { HeaderAccentY = S(17) };
        Place(settings, 22, 100, 716, 118);
        Controls.Add(settings);
        settings.Controls.Add(MakeLabel("游戏与地图", 28, 12, 180, 24, 10F, FontStyle.Bold, ThemePalette.TextPrimary));
        settings.Controls.Add(MakeLabel("自动识别安装目录", 550, 14, 148, 20, 8F, FontStyle.Regular, ThemePalette.TextMuted, ContentAlignment.MiddleRight));

        settings.Controls.Add(MakeLabel("游戏目录", 18, 44, 74, 26, 9F, FontStyle.Regular, ThemePalette.TextSecondary));
        var dirShell = new DarkInputShell(dpiScale);
        Place(dirShell, 96, 40, 510, 32);
        settings.Controls.Add(dirShell);

        directory.Font = new Font("Microsoft YaHei UI", 9F);
        directory.BackColor = ThemePalette.InputBg;
        directory.ForeColor = ThemePalette.TextPrimary;
        int dirH = Math.Min(S(24), Math.Max(S(16), directory.PreferredHeight));
        int dirY = (S(32) - dirH) / 2;
        directory.AutoSize = false;
        directory.SetBounds(S(10), dirY, S(490), dirH);
        dirShell.Controls.Add(directory);

        Place(browse, 616, 40, 82, 32);
        settings.Controls.Add(browse);

        settings.Controls.Add(MakeLabel("地图范围", 18, 82, 74, 26, 9F, FontStyle.Regular, ThemePalette.TextSecondary));
        Place(maps, 96, 79, 602, 30);
        settings.Controls.Add(maps);

        // Card 2 Left: 资源预读
        var resources = new DarkCard(dpiScale, 12) { HeaderAccentY = S(17), DividerY = S(126) };
        Place(resources, 22, 232, 350, 224);
        Controls.Add(resources);
        resources.Controls.Add(MakeLabel("资源预读", 28, 12, 140, 24, 10F, FontStyle.Bold, ThemePalette.TextPrimary));
        resources.Controls.Add(MakeLabel("按本局自动补读", 200, 14, 132, 20, 8F, FontStyle.Regular, ThemePalette.TextMuted, ContentAlignment.MiddleRight));
        Place(heroes, 18, 46, 314, 34); resources.Controls.Add(heroes);
        Place(automatic, 18, 86, 314, 34); resources.Controls.Add(automatic);
        Place(shared, 18, 136, 314, 34); resources.Controls.Add(shared);
        Place(shaders, 18, 176, 314, 34); resources.Controls.Add(shaders);

        // Card 3 Right: 出帧线程
        var affinity = new DarkCard(dpiScale, 12) { HeaderAccentY = S(17) };
        Place(affinity, 388, 232, 350, 224);
        Controls.Add(affinity);
        affinity.Controls.Add(MakeLabel("出帧线程", 28, 12, 140, 24, 10F, FontStyle.Bold, ThemePalette.TextPrimary));
        Place(recalibrate, 254, 11, 78, 26);
        affinity.Controls.Add(recalibrate);

        Place(bindThread, 18, 46, 314, 32);
        affinity.Controls.Add(bindThread);

        affinity.Controls.Add(MakeLabel("目标核心", 18, 86, 72, 26, 9F, FontStyle.Regular, ThemePalette.TextSecondary));
        Place(targetCore, 94, 83, 238, 30);
        affinity.Controls.Add(targetCore);

        Place(boostPriority, 18, 122, 314, 32);
        affinity.Controls.Add(boostPriority);

        Place(affinityStatus, 18, 162, 314, 46);
        affinity.Controls.Add(affinityStatus);
        SetAffinityStatus("绑定已关闭。");

        // Card 4 Bottom: 运行状态
        var activity = new DarkCard(dpiScale, 12) { HeaderAccentY = S(17) };
        Place(activity, 22, 470, 716, 148);
        Controls.Add(activity);
        activity.Controls.Add(MakeLabel("运行状态", 28, 12, 140, 24, 10F, FontStyle.Bold, ThemePalette.TextPrimary));
        activity.Controls.Add(percentLabel);
        Place(status, 18, 42, 680, 28);
        activity.Controls.Add(status);
        Place(progressBar, 18, 76, 680, 10);
        activity.Controls.Add(progressBar);
        Place(start, 18, 100, 126, 34);
        activity.Controls.Add(start);
        Place(stop, 156, 100, 88, 34);
        activity.Controls.Add(stop);
        activity.Controls.Add(MakeLabel("缓存写入 Windows 备用内存，不挤占可用空间", 340, 107, 358, 20, 8F, FontStyle.Regular, ThemePalette.TextMuted, ContentAlignment.MiddleRight));
        SetPreloadStatus("正在准备…", null);

        toolTip.SetToolTip(minBtn, "最小化到系统托盘");
        toolTip.SetToolTip(closeBtn, "关闭程序");
        toolTip.SetToolTip(recalibrate, "清除当前版本的缓存并重新标定出帧线程");

        tray = new MinimizeToTray(this);
#if TEST
        string settingsPath = Path.Combine(Environment.CurrentDirectory, @"work\affinity-preferences-test\affinity.ini");
#else
        string settingsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"LoLResourcePreloader\affinity.ini");
#endif
        affinityPreferences = new AffinityPreferences(settingsPath);
        try
        {
            affinityPreferences.Load();
            directory.Text = GameDirectoryLocator.Detect(affinityPreferences.GameDirectory);
            boostPriority.Checked = affinityPreferences.BoostPriority;
            if (affinityPreferences.Core >= 0)
            {
                if (SelectCore(affinityPreferences.Core))
                {
                    bindThread.Checked = affinityPreferences.Enabled;
                }
                else
                {
                    if (targetCore.Items.Count > 0) targetCore.SelectedIndex = 0;
                    bindThread.Checked = false;
                }
            }
            else
            {
                if (targetCore.Items.Count > 0) targetCore.SelectedIndex = 0;
                bindThread.Checked = affinityPreferences.Enabled;
            }
        }
        catch (IOException)
        {
            directory.Text = GameDirectoryLocator.Detect("");
        }
        catch (UnauthorizedAccessException)
        {
            directory.Text = GameDirectoryLocator.Detect("");
        }

        browse.Click += ChooseDirectory;
        start.Click += delegate { BeginPreload(0); };
        stop.Click += delegate { StopPreload(); };
        recalibrate.Click += delegate { HandleRecalibrate(); };
        timer.Tick += delegate { CheckForMatch(); };
        automatic.CheckedChanged += delegate { UpdateMonitoring(); };
        bindThread.CheckedChanged += delegate
        {
            if (!bindThread.Checked)
            {
                GameThreadAffinity.Cancel();
                waitingPendingRestore = GameThreadAffinity.HasPendingRestores();
            }
            else
            {
                waitingPendingRestore = false;
            }
            UpdateMonitoring();
            SaveAffinityPreferences();
        };
        targetCore.SelectedIndexChanged += delegate
        {
            if (bindThread.Checked) CheckAffinity();
            SaveAffinityPreferences();
        };
        boostPriority.CheckedChanged += delegate
        {
            if (bindThread.Checked) CheckAffinity();
            SaveAffinityPreferences();
        };
        Shown += delegate { UpdateMonitoring(); };
        FormClosing += delegate
        {
            timer.Stop();
            if (running != null) running.Cancel();
            GameThreadAffinity.Shutdown();
        };
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        DarkDwmHelper.ApplyWindowChrome(Handle);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        if (Width <= 1 || Height <= 1) return;
        using (var pen = new Pen(ThemePalette.WindowBorder, 1f))
        {
            e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
        }
    }

    private int S(int px)
    {
        return (int)Math.Round(px * dpiScale);
    }

    private void Place(Control control, int x, int y, int width, int height)
    {
        control.AutoSize = false;
        control.SetBounds(S(x), S(y), S(width), S(height));
    }

    private Label MakeLabel(string text, int x, int y, int width, int height, float size, FontStyle style, Color color)
    {
        return MakeLabel(text, x, y, width, height, size, style, color, ContentAlignment.MiddleLeft);
    }

    private Label MakeLabel(string text, int x, int y, int width, int height, float size, FontStyle style, Color color, ContentAlignment align)
    {
        var label = new Label
        {
            Text = text,
            Font = new Font("Microsoft YaHei UI", size, style),
            ForeColor = color,
            BackColor = Color.Transparent,
            TextAlign = align
        };
        Place(label, x, y, width, height);
        return label;
    }

    private void WireWindowDrag(Control control)
    {
        control.MouseDown += delegate(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left) DarkDwmHelper.BeginWindowDrag(Handle);
        };
    }

    private void SetAffinityStatus(string text)
    {
        string safe = text ?? "";
        affinityStatus.Text = safe;
        if (safe.IndexOf("已绑定", StringComparison.Ordinal) >= 0)
        {
            affinityStatus.DotColor = ThemePalette.StatusGreen;
            affinityStatus.ForeColor = ThemePalette.TextPrimary;
        }
        else if (safe.IndexOf("失败", StringComparison.Ordinal) >= 0 || safe.IndexOf("请先勾选", StringComparison.Ordinal) >= 0 || safe.IndexOf("拒绝", StringComparison.Ordinal) >= 0 || safe.IndexOf("无法", StringComparison.Ordinal) >= 0)
        {
            affinityStatus.DotColor = ThemePalette.StatusAmber;
            affinityStatus.ForeColor = Color.FromArgb(253, 230, 138);
        }
        else if (safe.IndexOf("标定", StringComparison.Ordinal) >= 0 || safe.IndexOf("等待", StringComparison.Ordinal) >= 0 || safe.IndexOf("监测", StringComparison.Ordinal) >= 0 || safe.IndexOf("尝试", StringComparison.Ordinal) >= 0)
        {
            affinityStatus.DotColor = ThemePalette.AccentCyan;
            affinityStatus.ForeColor = ThemePalette.BadgeText;
        }
        else
        {
            affinityStatus.DotColor = ThemePalette.StatusSlate;
            affinityStatus.ForeColor = ThemePalette.TextSecondary;
        }
    }

    private void SetPreloadStatus(string text, int? pct)
    {
        string safe = text ?? "";
        status.Text = safe;
        if (pct.HasValue)
        {
            if (pct.Value >= 100 && safe.IndexOf("完成", StringComparison.Ordinal) >= 0)
            {
                status.DotColor = ThemePalette.StatusGreen;
                status.ForeColor = ThemePalette.TextPrimary;
                percentLabel.Text = "已完成 · 100%";
                percentLabel.ForeColor = ThemePalette.StatusGreen;
            }
            else
            {
                status.DotColor = ThemePalette.AccentCyan;
                status.ForeColor = ThemePalette.TextPrimary;
                percentLabel.Text = pct.Value + "%";
                percentLabel.ForeColor = ThemePalette.AccentCyan;
            }
            return;
        }

        if (safe.IndexOf("完成", StringComparison.Ordinal) >= 0)
        {
            status.DotColor = ThemePalette.StatusGreen;
            status.ForeColor = ThemePalette.TextPrimary;
            percentLabel.Text = "已完成 · 100%";
            percentLabel.ForeColor = ThemePalette.StatusGreen;
        }
        else if (safe.IndexOf("失败", StringComparison.Ordinal) >= 0 || safe.IndexOf("无法", StringComparison.Ordinal) >= 0 || safe.IndexOf("请先", StringComparison.Ordinal) >= 0 || safe.IndexOf("请选择", StringComparison.Ordinal) >= 0 || safe.IndexOf("被拒", StringComparison.Ordinal) >= 0)
        {
            status.DotColor = ThemePalette.StatusAmber;
            status.ForeColor = Color.FromArgb(253, 230, 138);
            percentLabel.Text = safe.IndexOf("无法", StringComparison.Ordinal) >= 0 || safe.IndexOf("被拒", StringComparison.Ordinal) >= 0 ? "受限" : "异常";
            percentLabel.ForeColor = ThemePalette.StatusAmber;
        }
        else if (safe.IndexOf("停止", StringComparison.Ordinal) >= 0)
        {
            status.DotColor = ThemePalette.StatusSlate;
            status.ForeColor = ThemePalette.TextSecondary;
            percentLabel.Text = "已停止";
            percentLabel.ForeColor = ThemePalette.TextMuted;
        }
        else if (safe.IndexOf("正在监测", StringComparison.Ordinal) >= 0)
        {
            status.DotColor = ThemePalette.StatusGreen;
            status.ForeColor = ThemePalette.TextSecondary;
            percentLabel.Text = "监测中";
            percentLabel.ForeColor = ThemePalette.StatusGreen;
        }
        else if (safe.IndexOf("已检测到", StringComparison.Ordinal) >= 0 || safe.IndexOf("手动预读", StringComparison.Ordinal) >= 0 || safe.IndexOf("正在打开", StringComparison.Ordinal) >= 0)
        {
            status.DotColor = ThemePalette.AccentCyan;
            status.ForeColor = ThemePalette.TextPrimary;
            percentLabel.Text = "进行中";
            percentLabel.ForeColor = ThemePalette.AccentCyan;
        }
        else
        {
            status.DotColor = ThemePalette.StatusSlate;
            status.ForeColor = ThemePalette.TextSecondary;
            percentLabel.Text = "就绪";
            percentLabel.ForeColor = ThemePalette.TextMuted;
        }
    }

    private void HandleRecalibrate()
    {
        if (!bindThread.Checked)
        {
            SetAffinityStatus("请先勾选自动绑定出帧线程，再点击重新标定。");
            return;
        }
        GameThreadAffinity.ForceRecalibrate(directory.Text);
        CheckAffinity();
    }

    private Image LoadBrandImage()
    {
        try
        {
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("AppIcon.png"))
                if (stream != null) using (Image source = Image.FromStream(stream)) return new Bitmap(source);
        }
        catch (Exception) { }
        return Icon.ToBitmap();
    }

    private int SelectedCoreIndex()
    {
        var choice = targetCore.SelectedItem as CpuChoice;
        return choice != null ? choice.Index : cpuTopology.RecommendedCore;
    }

    private bool SelectCore(int coreIndex)
    {
        for (int i = 0; i < targetCore.Items.Count; i++)
        {
            var choice = targetCore.Items[i] as CpuChoice;
            if (choice != null && choice.Index == coreIndex)
            {
                targetCore.SelectedIndex = i;
                return true;
            }
        }
        return false;
    }

    private void SaveAffinityPreferences()
    {
        try { affinityPreferences.Save(bindThread.Checked, SelectedCoreIndex(), boostPriority.Checked, directory.Text); }
        catch (IOException ex) { MessageBox.Show(this, "无法保存绑定设置：" + ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        catch (UnauthorizedAccessException ex) { MessageBox.Show(this, "无法保存绑定设置：" + ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
    }

    private void ChooseDirectory(object sender, EventArgs e)
    {
        using (var picker = new FolderBrowserDialog { Description = "选择包含 League of Legends.exe 的 Game 文件夹", ShowNewFolderButton = false })
        {
            if (Directory.Exists(directory.Text)) picker.SelectedPath = directory.Text;
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            string path = picker.SelectedPath;
            string child = Path.Combine(path, "Game");
            if (!GameResources.IsGameDirectory(path) && GameResources.IsGameDirectory(child)) path = child;
            if (!GameResources.IsGameDirectory(path))
            {
                MessageBox.Show(this, "所选目录没有找到 League of Legends.exe。", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            directory.Text = path;
            SaveAffinityPreferences();
            UpdateMonitoring();
        }
    }

    private void PumpClosedBindingRestore()
    {
        if (bindThread.Checked) return;
        bool stillPending = GameThreadAffinity.PumpPendingRestores();
        if (stillPending)
        {
            waitingPendingRestore = true;
            SetAffinityStatus("绑定已关闭；正在后台重试恢复原线程设置…");
            if (!timer.Enabled) timer.Start();
            return;
        }
        if (waitingPendingRestore)
        {
            waitingPendingRestore = false;
            SetAffinityStatus("绑定已关闭；已恢复原线程设置。");
        }
        if (!automatic.Checked && !bindThread.Checked)
        {
            timer.Stop();
            monitoring = false;
        }
    }

    private void UpdateMonitoring()
    {
        timer.Stop();
        monitoring = false;
        bool validDir = GameResources.IsGameDirectory(directory.Text);
        bool pendingRestore = !bindThread.Checked && (waitingPendingRestore || GameThreadAffinity.HasPendingRestores());
        start.Enabled = running == null && validDir;

        if (!bindThread.Checked)
        {
            waitingPendingRestore = pendingRestore;
            SetAffinityStatus(pendingRestore ? "绑定已关闭；正在后台重试恢复原线程设置…" : "绑定已关闭。");
        }

        if (!validDir && running == null)
        {
            SetPreloadStatus("请选择游戏目录。", null);
            if (pendingRestore) timer.Start();
            return;
        }

        if (automatic.Checked || bindThread.Checked || pendingRestore)
        {
            timer.Start();
            CheckForMatch();
        }
        else if (running == null)
        {
            SetPreloadStatus("已关闭自动预读，可点击「立即预读」。", null);
        }
    }

    private void CheckForMatch()
    {
        bool validDir = GameResources.IsGameDirectory(directory.Text);
        if (validDir && (automatic.Checked || bindThread.Checked))
        {
            try
            {
                int newProcess = watcher.Observe(!monitoring);
                if (automatic.Checked && newProcess == 0) newProcess = MatchResources.FindCurrentProcess(directory.Text);
                if (!monitoring && running == null && automatic.Checked) SetPreloadStatus("正在监测下一次对局启动。窗口可最小化。", null);
                else if (!monitoring && running == null) SetPreloadStatus("自动预读已关闭。", null);
                monitoring = true;
                if (automatic.Checked && newProcess != 0)
                {
                    string key = MatchResources.ProcessKey(newProcess, directory.Text);
                    if (key != "" && key != lastAutoMatch)
                    {
                        lastAutoMatch = key;
                        if (running == null) BeginPreload(newProcess);
                        else pendingMatch = newProcess;
                    }
                }
            }
            catch (Win32Exception ex)
            {
                if (running == null) SetPreloadStatus("无法检测游戏进程（错误 " + ex.NativeErrorCode + "）；可手动预读地图。", null);
            }
            catch (InvalidOperationException)
            {
                if (running == null) SetPreloadStatus("暂时无法检测进程，仍可手动预读。", null);
            }
        }

        if (bindThread.Checked)
        {
            if (validDir) CheckAffinity();
        }
        else if (waitingPendingRestore || GameThreadAffinity.HasPendingRestores())
        {
            PumpClosedBindingRestore();
        }
    }

    private void CheckAffinity()
    {
        try
        {
            SetAffinityStatus(GameThreadAffinity.Tick(directory.Text, SelectedCoreIndex(), boostPriority.Checked));
        }
        catch (Exception ex) { SetAffinityStatus("线程绑定失败：" + ex.Message); }
    }

    private async void BeginPreload(int processId)
    {
        if (running != null) return;
        string[] files;
        try { files = MatchResources.BaseFiles(directory.Text, (MapSelection)maps.SelectedIndex, shared.Checked, shaders.Checked); }
        catch (IOException ex) { SetPreloadStatus(ex.Message, null); return; }
        bool manualPermissionDenied = false;
        if (processId == 0 && heroes.Checked)
        {
            try { processId = MatchResources.FindCurrentProcess(directory.Text); }
            catch (Win32Exception ex) { manualPermissionDenied = ex.NativeErrorCode == 5; }
            catch (InvalidOperationException) { }
        }
        string gameDirectory = directory.Text;
        bool includeHeroes = heroes.Checked;

        var request = new CancellationTokenSource();
        running = request;
        SetBusy(true);
        progressBar.Value = 0;
        string trigger = processId == 0 ? "手动预读" : "已检测到对局";
        SetPreloadStatus(trigger + "，正在打开资源文件…", 0);
        var updates = new Progress<PrefetchProgress>(value =>
        {
            if (running != request || request.IsCancellationRequested || IsDisposed) return;
            progressBar.Value = value.Percent;
            SetPreloadStatus(string.Format("{0} · {1} · {2}%", trigger, value.Name, value.Percent), value.Percent);
        });

        try
        {
            int pid = processId;
            MatchResources.Result result = await Task.Run(() => MatchResources.Run(gameDirectory, files, includeHeroes ? pid : 0, request.Token,
                (name, percent) => ((IProgress<PrefetchProgress>)updates).Report(new PrefetchProgress(name, percent))));
            if (!IsDisposed)
            {
                progressBar.Value = 100;
                SetPreloadStatus("预读请求完成：" + result.Files + " 个文件；" +
                    (includeHeroes ? (manualPermissionDenied || result.HeroPermissionDenied ? "进程访问被拒，未识别英雄；" : (pid == 0 ? "未检测到对局，未预读英雄；" : (result.Heroes == 0 ? "未识别到本局英雄；" : "识别 " + result.Heroes + " 位英雄；"))) : "") +
                    (result.Missing > 0 ? "缺失 " + result.Missing + " 个文件；" : "") +
                    (result.Failed > 0 ? "读取失败 " + result.Failed + " 个文件；" : "") +
                    (automatic.Checked ? " 正在监测下一局。" : ""), 100);
            }
        }
        catch (OperationCanceledException) { if (!IsDisposed) SetPreloadStatus("已停止预读。", null); }
        catch (Exception ex) { if (!IsDisposed) SetPreloadStatus("预读失败 · " + ex.Message, null); }
        finally
        {
            running = null;
            request.Dispose();
            if (!IsDisposed)
            {
                SetBusy(false);
                if (pendingMatch != 0 && automatic.Checked)
                {
                    int next = pendingMatch; pendingMatch = 0;
                    try { if (MatchResources.ProcessKey(next, directory.Text) != "") BeginPreload(next); }
                    catch (Win32Exception ex) { SetPreloadStatus("无法检测游戏进程（错误 " + ex.NativeErrorCode + "）；可手动预读地图。", null); }
                }
                else pendingMatch = 0;
            }
        }
    }

    private void SetBusy(bool busy)
    {
        maps.Enabled = shared.Enabled = shaders.Enabled = heroes.Enabled = browse.Enabled = !busy;
        start.Enabled = !busy && GameResources.IsGameDirectory(directory.Text);
        stop.Enabled = busy;
    }

    private void StopPreload()
    {
        if (running == null) return;
        running.Cancel();
        stop.Enabled = false;
        SetPreloadStatus("正在停止…", null);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            tray.Dispose();
            timer.Dispose();
            toolTip.Dispose();
            if (brandImage != null) brandImage.Dispose();
        }
        base.Dispose(disposing);
    }

    private struct PrefetchProgress
    {
        internal readonly string Name;
        internal readonly int Percent;

        internal PrefetchProgress(string name, int percent) { Name = name; Percent = percent; }
    }
}
