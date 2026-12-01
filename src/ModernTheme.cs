using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

internal static class ThemePalette
{
    internal static readonly Color CanvasBg = Color.FromArgb(10, 15, 28);
    internal static readonly Color WindowBorder = Color.FromArgb(31, 46, 71);
    internal static readonly Color HeaderLeft = Color.FromArgb(11, 18, 33);
    internal static readonly Color HeaderMid = Color.FromArgb(18, 29, 52);
    internal static readonly Color HeaderRight = Color.FromArgb(11, 18, 33);
    internal static readonly Color HeaderDivider = Color.FromArgb(28, 42, 66);

    internal static readonly Color CardBg = Color.FromArgb(17, 24, 39);
    internal static readonly Color CardBorder = Color.FromArgb(31, 45, 70);
    internal static readonly Color CardTopHighlight = Color.FromArgb(16, 255, 255, 255);
    internal static readonly Color CardDivider = Color.FromArgb(27, 40, 62);

    internal static readonly Color InputBg = Color.FromArgb(12, 19, 34);
    internal static readonly Color InputBorder = Color.FromArgb(36, 50, 75);
    internal static readonly Color InputHoverBorder = Color.FromArgb(56, 189, 248);

    internal static readonly Color PrimaryLeft = Color.FromArgb(37, 99, 235);
    internal static readonly Color PrimaryRight = Color.FromArgb(14, 165, 233);
    internal static readonly Color PrimaryHoverLeft = Color.FromArgb(59, 130, 246);
    internal static readonly Color PrimaryHoverRight = Color.FromArgb(56, 189, 248);
    internal static readonly Color PrimaryPressLeft = Color.FromArgb(29, 78, 216);
    internal static readonly Color PrimaryPressRight = Color.FromArgb(2, 132, 199);

    internal static readonly Color SecondaryBg = Color.FromArgb(24, 34, 53);
    internal static readonly Color SecondaryHoverBg = Color.FromArgb(34, 48, 74);
    internal static readonly Color SecondaryPressBg = Color.FromArgb(19, 28, 44);
    internal static readonly Color SecondaryBorder = Color.FromArgb(43, 59, 88);

    internal static readonly Color DangerBg = Color.FromArgb(44, 21, 32);
    internal static readonly Color DangerBorder = Color.FromArgb(225, 29, 72);
    internal static readonly Color DangerText = Color.FromArgb(253, 164, 175);
    internal static readonly Color DangerHoverBg = Color.FromArgb(190, 18, 60);
    internal static readonly Color DangerPressBg = Color.FromArgb(159, 18, 57);

    internal static readonly Color DisabledBg = Color.FromArgb(20, 28, 43);
    internal static readonly Color DisabledBorder = Color.FromArgb(30, 41, 59);
    internal static readonly Color DisabledText = Color.FromArgb(75, 92, 120);

    internal static readonly Color TextPrimary = Color.FromArgb(241, 245, 249);
    internal static readonly Color TextSecondary = Color.FromArgb(148, 163, 184);
    internal static readonly Color TextMuted = Color.FromArgb(100, 116, 139);
    internal static readonly Color AccentCyan = Color.FromArgb(56, 189, 248);
    internal static readonly Color BadgeBg = Color.FromArgb(19, 32, 56);
    internal static readonly Color BadgeBorder = Color.FromArgb(36, 59, 97);
    internal static readonly Color BadgeText = Color.FromArgb(125, 211, 252);

    internal static readonly Color WellBg = Color.FromArgb(11, 18, 32);
    internal static readonly Color WellBorder = Color.FromArgb(27, 40, 64);

    internal static readonly Color StatusGreen = Color.FromArgb(52, 211, 153);
    internal static readonly Color StatusAmber = Color.FromArgb(251, 191, 36);
    internal static readonly Color StatusRed = Color.FromArgb(244, 63, 94);
    internal static readonly Color StatusSlate = Color.FromArgb(100, 116, 139);

    internal static GraphicsPath CreateRoundedRect(RectangleF bounds, float radius)
    {
        var path = new GraphicsPath();
        if (bounds.Width <= 0f || bounds.Height <= 0f)
        {
            path.AddRectangle(bounds);
            return path;
        }
        float maxR = Math.Min(bounds.Width, bounds.Height) * 0.5f;
        float r = Math.Max(0f, Math.Min(radius, maxR));
        float d = r * 2f;
        if (d < 0.5f)
        {
            path.AddRectangle(bounds);
            return path;
        }
        path.AddArc(bounds.X, bounds.Y, d, d, 180f, 90f);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270f, 90f);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0f, 90f);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90f, 90f);
        path.CloseFigure();
        return path;
    }
}

internal static class DarkDwmHelper
{
    private const int WM_NCLBUTTONDOWN = 0x00A1;
    private static readonly IntPtr HTCAPTION = new IntPtr(2);

    [DllImport("user32.dll")]
    private static extern bool SetProcessDPIAware();

    [DllImport("user32.dll")]
    private static extern IntPtr SetProcessDpiAwarenessContext(IntPtr value);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    internal static void EnableDpiAwareness()
    {
        try
        {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
            if (SetProcessDpiAwarenessContext(new IntPtr(-4)) != IntPtr.Zero) return;
        }
        catch (EntryPointNotFoundException) { }
        catch (DllNotFoundException) { }
        catch (Exception) { }

        try { SetProcessDPIAware(); }
        catch (Exception) { }
    }

    internal static void ApplyWindowChrome(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return;
        try
        {
            int useDark = 1;
            if (DwmSetWindowAttribute(hwnd, 20, ref useDark, 4) != 0)
                DwmSetWindowAttribute(hwnd, 19, ref useDark, 4);
        }
        catch (Exception) { }

        try
        {
            // DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2
            int round = 2;
            DwmSetWindowAttribute(hwnd, 33, ref round, 4);
        }
        catch (Exception) { }
    }

    internal static void BeginWindowDrag(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return;
        try
        {
            ReleaseCapture();
            SendMessage(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, IntPtr.Zero);
        }
        catch (Exception) { }
    }
}

internal sealed class DarkHeaderPanel : Panel
{
    private readonly float dpiScale;

    internal DarkHeaderPanel(float dpiScale)
    {
        this.dpiScale = dpiScale;
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint, true);
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button == MouseButtons.Left)
        {
            Form form = FindForm();
            if (form != null) DarkDwmHelper.BeginWindowDrag(form.Handle);
        }
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        Rectangle rect = new Rectangle(0, 0, Width, Height);
        if (rect.Width <= 0 || rect.Height <= 0) return;

        using (var bg = new LinearGradientBrush(rect, ThemePalette.HeaderLeft, ThemePalette.HeaderRight, LinearGradientMode.Horizontal))
        {
            var blend = new ColorBlend(3);
            blend.Colors = new Color[] { ThemePalette.HeaderLeft, ThemePalette.HeaderMid, ThemePalette.HeaderRight };
            blend.Positions = new float[] { 0f, 0.42f, 1f };
            bg.InterpolationColors = blend;
            g.FillRectangle(bg, rect);
        }

        // Ambient radial cyan glow behind the brand icon
        float gx = 12f * dpiScale;
        float gy = 4f * dpiScale;
        float gw = 86f * dpiScale;
        float gh = 78f * dpiScale;
        using (var glowPath = new GraphicsPath())
        {
            glowPath.AddEllipse(gx, gy, gw, gh);
            using (var glowBrush = new PathGradientBrush(glowPath))
            {
                glowBrush.CenterColor = Color.FromArgb(46, 56, 189, 248);
                glowBrush.SurroundColors = new Color[] { Color.FromArgb(0, 56, 189, 248) };
                g.FillEllipse(glowBrush, gx, gy, gw, gh);
            }
        }

        // Bottom divider and cyan highlight streak
        int divY = Height - 1;
        using (var pen = new Pen(ThemePalette.HeaderDivider, 1f))
        {
            g.DrawLine(pen, 0, divY, Width, divY);
        }
        int streakW = Math.Min(Width, (int)Math.Round(240f * dpiScale));
        if (streakW > 2)
        {
            Rectangle streakRect = new Rectangle(0, divY, streakW, 1);
            using (var streakBrush = new LinearGradientBrush(streakRect, Color.FromArgb(140, 14, 165, 233), Color.FromArgb(0, 14, 165, 233), LinearGradientMode.Horizontal))
            using (var streakPen = new Pen(streakBrush, 1f))
            {
                g.DrawLine(streakPen, 0, divY, streakW, divY);
            }
        }
    }
}

internal sealed class DarkCard : Panel
{
    private readonly float dpiScale;
    private readonly float radius;
    private readonly Color fill;
    private readonly Color border;

    internal int HeaderAccentY { get; set; }
    internal int DividerY { get; set; }

    internal DarkCard(float dpiScale, int radiusPx = 12)
        : this(dpiScale, radiusPx, ThemePalette.CardBg, ThemePalette.CardBorder)
    {
    }

    internal DarkCard(float dpiScale, int radiusPx, Color fill, Color border)
    {
        this.dpiScale = dpiScale;
        this.radius = radiusPx * dpiScale;
        this.fill = fill;
        this.border = border;
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint, true);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        using (var clearBrush = new SolidBrush(Parent == null ? ThemePalette.CanvasBg : Parent.BackColor))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if (Width <= 2 || Height <= 2) return;

        RectangleF bounds = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
        using (GraphicsPath path = ThemePalette.CreateRoundedRect(bounds, radius))
        using (var fillBrush = new SolidBrush(fill))
        using (var borderPen = new Pen(border, 1f))
        {
            g.FillPath(fillBrush, path);
            g.DrawPath(borderPen, path);
        }

        // Subtle top inner glass highlight
        float inset = Math.Max(radius * 0.7f, 10f * dpiScale);
        if (Width > inset * 2f)
        {
            using (var hiPen = new Pen(ThemePalette.CardTopHighlight, 1f))
            {
                g.DrawLine(hiPen, inset, 1.5f, Width - inset, 1.5f);
            }
        }

        // Optional crisp vertical Hextech cyan accent bar for card header
        if (HeaderAccentY > 0)
        {
            float barX = 16f * dpiScale;
            float barY = HeaderAccentY;
            float barW = Math.Max(3f, 3f * dpiScale);
            float barH = Math.Max(12f, 14f * dpiScale);
            RectangleF barRect = new RectangleF(barX, barY, barW, barH);
            using (GraphicsPath barPath = ThemePalette.CreateRoundedRect(barRect, barW * 0.5f))
            using (var barBrush = new LinearGradientBrush(barRect, ThemePalette.AccentCyan, ThemePalette.PrimaryLeft, LinearGradientMode.Vertical))
            {
                g.FillPath(barBrush, barPath);
            }
        }

        // Optional horizontal divider inside card
        if (DividerY > 0 && DividerY < Height - 4)
        {
            float pad = 18f * dpiScale;
            if (Width > pad * 2f)
            {
                using (var divPen = new Pen(ThemePalette.CardDivider, 1f))
                {
                    g.DrawLine(divPen, pad, DividerY, Width - pad, DividerY);
                }
            }
        }
    }
}

internal sealed class DarkInputShell : Panel
{
    private readonly float dpiScale;

    internal DarkInputShell(float dpiScale)
    {
        this.dpiScale = dpiScale;
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint, true);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        using (var clearBrush = new SolidBrush(Parent == null ? ThemePalette.CardBg : Parent.BackColor))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if (Width <= 2 || Height <= 2) return;

        RectangleF bounds = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
        using (GraphicsPath path = ThemePalette.CreateRoundedRect(bounds, 8f * dpiScale))
        using (var bg = new SolidBrush(ThemePalette.InputBg))
        using (var pen = new Pen(ThemePalette.InputBorder, 1f))
        {
            g.FillPath(bg, path);
            g.DrawPath(pen, path);
        }
    }
}

internal sealed class ToggleSwitch : CheckBox
{
    private readonly float dpiScale;
    private bool hovered;

    internal ToggleSwitch(float dpiScale)
    {
        this.dpiScale = dpiScale;
        AutoSize = false;
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        hovered = true;
        Invalidate();
        base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        hovered = false;
        Invalidate();
        base.OnMouseLeave(e);
    }

    protected override void OnPaint(PaintEventArgs pevent)
    {
        Graphics g = pevent.Graphics;
        using (var clearBrush = new SolidBrush(Parent == null ? ThemePalette.CardBg : Parent.BackColor))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

        float trackW = 38f * dpiScale;
        float trackH = 20f * dpiScale;
        float trackX = Width - trackW - 2f * dpiScale;
        float trackY = (Height - trackH) * 0.5f;
        RectangleF trackRect = new RectangleF(trackX, trackY, trackW, trackH);

        // Draw left-aligned label text
        int textRight = Math.Max(10, (int)Math.Floor(trackX - 8f * dpiScale));
        Rectangle textRect = new Rectangle(0, 0, textRight, Height);
        Color labelColor = Enabled ? ThemePalette.TextPrimary : ThemePalette.DisabledText;
        TextRenderer.DrawText(g, Text ?? "", Font, textRect, labelColor,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);

        // Draw pill track
        using (GraphicsPath trackPath = ThemePalette.CreateRoundedRect(trackRect, trackH * 0.5f))
        {
            if (!Enabled)
            {
                using (var fillBrush = new SolidBrush(ThemePalette.DisabledBg))
                using (var pen = new Pen(ThemePalette.DisabledBorder, 1f))
                {
                    g.FillPath(fillBrush, trackPath);
                    g.DrawPath(pen, trackPath);
                }
            }
            else if (Checked)
            {
                Color c1 = hovered ? ThemePalette.PrimaryHoverLeft : ThemePalette.PrimaryLeft;
                Color c2 = hovered ? ThemePalette.PrimaryHoverRight : ThemePalette.PrimaryRight;
                using (var fillBrush = new LinearGradientBrush(trackRect, c1, c2, LinearGradientMode.Horizontal))
                {
                    g.FillPath(fillBrush, trackPath);
                }
            }
            else
            {
                Color trackFill = Color.FromArgb(26, 36, 56);
                Color trackBorder = hovered ? Color.FromArgb(75, 101, 142) : Color.FromArgb(51, 69, 99);
                using (var fillBrush = new SolidBrush(trackFill))
                using (var pen = new Pen(trackBorder, 1f))
                {
                    g.FillPath(fillBrush, trackPath);
                    g.DrawPath(pen, trackPath);
                }
            }
        }

        // Draw circular thumb
        float pad = 3f * dpiScale;
        float thumbSize = trackH - pad * 2f;
        float thumbX = Checked ? (trackRect.Right - pad - thumbSize) : (trackRect.X + pad);
        float thumbY = trackRect.Y + pad;
        RectangleF thumbRect = new RectangleF(thumbX, thumbY, thumbSize, thumbSize);
        Color thumbColor = !Enabled
            ? Color.FromArgb(71, 85, 105)
            : (Checked ? Color.White : Color.FromArgb(148, 163, 184));
        using (var thumbBrush = new SolidBrush(thumbColor))
        {
            g.FillEllipse(thumbBrush, thumbRect);
        }
    }
}

internal enum ButtonKind
{
    Primary,
    Secondary,
    Danger
}

internal sealed class RoundedButton : Button
{
    private readonly float dpiScale;
    private readonly ButtonKind kind;
    private bool hovered;
    private bool pressed;

    internal RoundedButton(float dpiScale, ButtonKind kind)
    {
        this.dpiScale = dpiScale;
        this.kind = kind;
        UseVisualStyleBackColor = false;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        hovered = true;
        Invalidate();
        base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        hovered = false;
        pressed = false;
        Invalidate();
        base.OnMouseLeave(e);
    }

    protected override void OnMouseDown(MouseEventArgs mevent)
    {
        if (mevent.Button == MouseButtons.Left)
        {
            pressed = true;
            Invalidate();
        }
        base.OnMouseDown(mevent);
    }

    protected override void OnMouseUp(MouseEventArgs mevent)
    {
        pressed = false;
        Invalidate();
        base.OnMouseUp(mevent);
    }

    protected override void OnPaint(PaintEventArgs pevent)
    {
        Graphics g = pevent.Graphics;
        using (var clearBrush = new SolidBrush(Parent == null ? ThemePalette.CardBg : Parent.BackColor))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
        if (Width <= 2 || Height <= 2) return;

        RectangleF bounds = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
        float radius = 8f * dpiScale;
        Color textColor = ThemePalette.TextPrimary;

        using (GraphicsPath path = ThemePalette.CreateRoundedRect(bounds, radius))
        {
            if (!Enabled)
            {
                textColor = ThemePalette.DisabledText;
                using (var bg = new SolidBrush(ThemePalette.DisabledBg))
                using (var pen = new Pen(ThemePalette.DisabledBorder, 1f))
                {
                    g.FillPath(bg, path);
                    g.DrawPath(pen, path);
                }
            }
            else if (kind == ButtonKind.Primary)
            {
                Color c1 = pressed ? ThemePalette.PrimaryPressLeft : (hovered ? ThemePalette.PrimaryHoverLeft : ThemePalette.PrimaryLeft);
                Color c2 = pressed ? ThemePalette.PrimaryPressRight : (hovered ? ThemePalette.PrimaryHoverRight : ThemePalette.PrimaryRight);
                textColor = Color.White;
                using (var bg = new LinearGradientBrush(bounds, c1, c2, LinearGradientMode.Horizontal))
                {
                    g.FillPath(bg, path);
                }
                if (hovered && !pressed)
                {
                    using (var sheen = new Pen(Color.FromArgb(80, 186, 230, 253), 1f))
                    {
                        g.DrawPath(sheen, path);
                    }
                }
            }
            else if (kind == ButtonKind.Danger)
            {
                Color bgColor = pressed ? ThemePalette.DangerPressBg : (hovered ? ThemePalette.DangerHoverBg : ThemePalette.DangerBg);
                Color borderColor = ThemePalette.DangerBorder;
                textColor = hovered ? Color.White : ThemePalette.DangerText;
                using (var bg = new SolidBrush(bgColor))
                using (var pen = new Pen(borderColor, 1f))
                {
                    g.FillPath(bg, path);
                    g.DrawPath(pen, path);
                }
            }
            else
            {
                Color bgColor = pressed ? ThemePalette.SecondaryPressBg : (hovered ? ThemePalette.SecondaryHoverBg : ThemePalette.SecondaryBg);
                Color borderColor = hovered ? ThemePalette.AccentCyan : ThemePalette.SecondaryBorder;
                textColor = Color.FromArgb(226, 232, 240);
                using (var bg = new SolidBrush(bgColor))
                using (var pen = new Pen(borderColor, 1f))
                {
                    g.FillPath(bg, path);
                    g.DrawPath(pen, path);
                }
            }
        }

        Rectangle textBounds = new Rectangle(0, 0, Width, Height);
        TextRenderer.DrawText(g, Text ?? "", Font, textBounds, textColor,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
    }
}

internal enum CaptionButtonKind
{
    Minimize,
    Close
}

internal sealed class CaptionButton : Control
{
    private readonly float dpiScale;
    private readonly CaptionButtonKind kind;
    private bool hovered;
    private bool pressed;

    internal CaptionButton(float dpiScale, CaptionButtonKind kind)
    {
        this.dpiScale = dpiScale;
        this.kind = kind;
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        hovered = true;
        Invalidate();
        base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        hovered = false;
        pressed = false;
        Invalidate();
        base.OnMouseLeave(e);
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        if (e.Button == MouseButtons.Left)
        {
            pressed = true;
            Invalidate();
        }
        base.OnMouseDown(e);
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
        pressed = false;
        Invalidate();
        base.OnMouseUp(e);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        using (var clearBrush = new SolidBrush(ThemePalette.HeaderRight))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;

        if (hovered || pressed)
        {
            Color hoverFill;
            if (kind == CaptionButtonKind.Close)
                hoverFill = pressed ? Color.FromArgb(185, 28, 28) : Color.FromArgb(220, 38, 38);
            else
                hoverFill = pressed ? Color.FromArgb(24, 37, 61) : Color.FromArgb(30, 44, 71);

            RectangleF r = new RectangleF(1f, 1f, Width - 2f, Height - 2f);
            using (GraphicsPath path = ThemePalette.CreateRoundedRect(r, 6f * dpiScale))
            using (var bg = new SolidBrush(hoverFill))
            {
                g.FillPath(bg, path);
            }
        }

        Color iconColor = hovered ? Color.White : Color.FromArgb(164, 179, 204);
        float penW = Math.Max(1.4f, 1.5f * dpiScale);
        using (var pen = new Pen(iconColor, penW))
        {
            pen.StartCap = LineCap.Round;
            pen.EndCap = LineCap.Round;
            float cx = Width * 0.5f;
            float cy = Height * 0.5f;
            if (kind == CaptionButtonKind.Minimize)
            {
                float half = 5f * dpiScale;
                g.DrawLine(pen, cx - half, cy, cx + half, cy);
            }
            else
            {
                float half = 4.5f * dpiScale;
                g.DrawLine(pen, cx - half, cy - half, cx + half, cy + half);
                g.DrawLine(pen, cx + half, cy - half, cx - half, cy + half);
            }
        }
    }
}

internal sealed class DarkComboBox : ComboBox
{
    private const int WM_PAINT = 0x000F;
    private const int WM_PRINT = 0x0317;
    private const int WM_PRINTCLIENT = 0x0318;

    private readonly float dpiScale;
    private bool hovered;

    internal DarkComboBox(float dpiScale)
    {
        this.dpiScale = dpiScale;
        DropDownStyle = ComboBoxStyle.DropDownList;
        DrawMode = DrawMode.OwnerDrawFixed;
        FlatStyle = FlatStyle.Flat;
        IntegralHeight = false;
        BackColor = ThemePalette.InputBg;
        ForeColor = ThemePalette.TextPrimary;
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        hovered = true;
        Invalidate();
        base.OnMouseEnter(e);
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        hovered = false;
        Invalidate();
        base.OnMouseLeave(e);
    }

    protected override void OnDropDownClosed(EventArgs e)
    {
        base.OnDropDownClosed(e);
        Invalidate();
    }

    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);

        if (m.Msg == WM_PAINT)
        {
            using (Graphics g = Graphics.FromHwnd(Handle))
            {
                DrawControl(g);
            }
        }
        else if ((m.Msg == WM_PRINT || m.Msg == WM_PRINTCLIENT) && m.WParam != IntPtr.Zero)
        {
            using (Graphics g = Graphics.FromHdc(m.WParam))
            {
                DrawControl(g);
            }
        }
    }

    private void DrawControl(Graphics g)
    {
        if (Width <= 2 || Height <= 2) return;
        using (var clearBrush = new SolidBrush(ThemePalette.CardBg))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

        RectangleF bounds = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
        Color bgColor = Enabled ? ThemePalette.InputBg : ThemePalette.DisabledBg;
        Color borderColor = !Enabled
            ? ThemePalette.DisabledBorder
            : ((DroppedDown || Focused) ? ThemePalette.AccentCyan : (hovered ? Color.FromArgb(59, 85, 126) : ThemePalette.InputBorder));

        using (GraphicsPath path = ThemePalette.CreateRoundedRect(bounds, 8f * dpiScale))
        using (var bgBrush = new SolidBrush(bgColor))
        using (var borderPen = new Pen(borderColor, 1f))
        {
            g.FillPath(bgBrush, path);
            g.DrawPath(borderPen, path);
        }

        // Selected item text
        int leftPad = (int)Math.Round(10f * dpiScale);
        int rightReserve = (int)Math.Round(28f * dpiScale);
        Rectangle textRect = new Rectangle(leftPad, 0, Math.Max(10, Width - leftPad - rightReserve), Height);
        string text = "";
        if (SelectedIndex >= 0 && SelectedItem != null) text = GetItemText(SelectedItem);
        else if (!string.IsNullOrEmpty(Text)) text = Text;

        Color textColor = Enabled ? ThemePalette.TextPrimary : ThemePalette.DisabledText;
        TextRenderer.DrawText(g, text, Font, textRect, textColor,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);

        // Crisp V-chevron
        float cx = Width - 15f * dpiScale;
        float cy = Height * 0.5f;
        float arm = 3.6f * dpiScale;
        Color chevColor = Enabled ? ThemePalette.TextSecondary : ThemePalette.DisabledText;
        using (var pen = new Pen(chevColor, Math.Max(1.4f, 1.5f * dpiScale)))
        {
            pen.StartCap = LineCap.Round;
            pen.EndCap = LineCap.Round;
            pen.LineJoin = LineJoin.Round;
            g.DrawLine(pen, cx - arm, cy - arm * 0.45f, cx, cy + arm * 0.55f);
            g.DrawLine(pen, cx, cy + arm * 0.55f, cx + arm, cy - arm * 0.45f);
        }
    }

    protected override void OnDrawItem(DrawItemEventArgs e)
    {
        if (e.Index < 0 || e.Index >= Items.Count) return;

        bool selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
        Color rowBg = selected ? Color.FromArgb(24, 46, 82) : Color.FromArgb(14, 22, 38);
        Color textColor = selected ? Color.White : Color.FromArgb(203, 213, 225);

        using (var bg = new SolidBrush(rowBg))
        {
            e.Graphics.FillRectangle(bg, e.Bounds);
        }
        if (selected)
        {
            int stripeW = Math.Max(3, (int)Math.Round(3f * dpiScale));
            using (var stripe = new SolidBrush(ThemePalette.AccentCyan))
            {
                e.Graphics.FillRectangle(stripe, e.Bounds.X, e.Bounds.Y + 2, stripeW, Math.Max(4, e.Bounds.Height - 4));
            }
        }

        int pad = (int)Math.Round(10f * dpiScale);
        Rectangle textRect = new Rectangle(e.Bounds.X + pad, e.Bounds.Y, Math.Max(10, e.Bounds.Width - pad * 2), e.Bounds.Height);
        TextRenderer.DrawText(e.Graphics, GetItemText(Items[e.Index]), Font, textRect, textColor,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
    }
}

internal sealed class GlowProgressBar : ProgressBar
{
    internal GlowProgressBar()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        using (var clearBrush = new SolidBrush(Parent == null ? ThemePalette.CardBg : Parent.BackColor))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        if (Width <= 2 || Height <= 2) return;

        RectangleF track = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
        float radius = track.Height * 0.5f;
        using (GraphicsPath trackPath = ThemePalette.CreateRoundedRect(track, radius))
        {
            using (var bg = new SolidBrush(Color.FromArgb(11, 18, 32)))
            {
                g.FillPath(bg, trackPath);
            }
            using (var pen = new Pen(Color.FromArgb(30, 43, 66), 1f))
            {
                g.DrawPath(pen, trackPath);
            }

            int span = Math.Max(1, Maximum - Minimum);
            double ratio = Math.Max(0.0, Math.Min(1.0, (Value - Minimum) / (double)span));
            if (ratio > 0.005)
            {
                float fillW = Math.Max(track.Height, (float)(track.Width * ratio));
                RectangleF fillRect = new RectangleF(track.X, track.Y, fillW, track.Height);
                Region prevClip = g.Clip;
                g.SetClip(trackPath);
                using (GraphicsPath fillPath = ThemePalette.CreateRoundedRect(fillRect, radius))
                using (var fillBrush = new LinearGradientBrush(fillRect, Color.FromArgb(37, 99, 235), ThemePalette.AccentCyan, LinearGradientMode.Horizontal))
                {
                    var blend = new ColorBlend(3);
                    blend.Colors = new Color[] { Color.FromArgb(37, 99, 235), Color.FromArgb(6, 182, 212), ThemePalette.AccentCyan };
                    blend.Positions = new float[] { 0f, 0.55f, 1f };
                    fillBrush.InterpolationColors = blend;
                    g.FillPath(fillBrush, fillPath);
                }
                // Soft top sheen highlight
                RectangleF sheenRect = new RectangleF(fillRect.X + 2f, fillRect.Y + 1f, Math.Max(2f, fillRect.Width - 4f), Math.Max(1.5f, fillRect.Height * 0.35f));
                using (var sheenBrush = new SolidBrush(Color.FromArgb(55, 255, 255, 255)))
                {
                    g.FillRectangle(sheenBrush, sheenRect);
                }
                g.Clip = prevClip;
            }
        }
    }
}

internal sealed class BadgeLabel : Label
{
    private readonly float dpiScale;

    internal BadgeLabel(float dpiScale)
    {
        this.dpiScale = dpiScale;
        AutoSize = false;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button == MouseButtons.Left)
        {
            Form form = FindForm();
            if (form != null) DarkDwmHelper.BeginWindowDrag(form.Handle);
        }
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        using (var clearBrush = new SolidBrush(ThemePalette.HeaderRight))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
        if (Width <= 4 || Height <= 4) return;

        RectangleF pill = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
        using (GraphicsPath path = ThemePalette.CreateRoundedRect(pill, pill.Height * 0.5f))
        using (var bg = new SolidBrush(ThemePalette.BadgeBg))
        using (var border = new Pen(ThemePalette.BadgeBorder, 1f))
        {
            g.FillPath(bg, path);
            g.DrawPath(border, path);
        }

        float dotSize = 6f * dpiScale;
        float dotX = 11f * dpiScale;
        float dotY = (Height - dotSize) * 0.5f;
        float haloSize = 11f * dpiScale;
        using (var halo = new SolidBrush(Color.FromArgb(50, 56, 189, 248)))
        using (var dot = new SolidBrush(ThemePalette.AccentCyan))
        {
            g.FillEllipse(halo, dotX - (haloSize - dotSize) * 0.5f, dotY - (haloSize - dotSize) * 0.5f, haloSize, haloSize);
            g.FillEllipse(dot, dotX, dotY, dotSize, dotSize);
        }

        int textX = (int)Math.Round(dotX + dotSize + 7f * dpiScale);
        Rectangle textRect = new Rectangle(textX, 0, Math.Max(10, Width - textX - (int)Math.Round(10f * dpiScale)), Height);
        TextRenderer.DrawText(g, Text ?? "", Font, textRect, ThemePalette.BadgeText,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
    }
}

internal sealed class StatusDotLabel : Label
{
    private readonly float dpiScale;
    private Color dotColor = ThemePalette.StatusSlate;
    private bool insetWell;

    internal Color DotColor
    {
        get { return dotColor; }
        set
        {
            if (dotColor != value)
            {
                dotColor = value;
                Invalidate();
            }
        }
    }

    internal bool InsetWell
    {
        get { return insetWell; }
        set
        {
            if (insetWell != value)
            {
                insetWell = value;
                Invalidate();
            }
        }
    }

    internal StatusDotLabel(float dpiScale)
    {
        this.dpiScale = dpiScale;
        AutoSize = false;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        using (var clearBrush = new SolidBrush(Parent == null ? ThemePalette.CardBg : Parent.BackColor))
        {
            g.FillRectangle(clearBrush, 0, 0, Width, Height);
        }
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
        if (Width <= 4 || Height <= 4) return;

        if (insetWell)
        {
            RectangleF well = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (GraphicsPath path = ThemePalette.CreateRoundedRect(well, 8f * dpiScale))
            using (var bg = new SolidBrush(ThemePalette.WellBg))
            using (var border = new Pen(ThemePalette.WellBorder, 1f))
            {
                g.FillPath(bg, path);
                g.DrawPath(border, path);
            }
        }

        float dotSize = 7f * dpiScale;
        float haloSize = 13f * dpiScale;
        float dotX = (insetWell ? 11f : 2f) * dpiScale;
        float dotY = insetWell ? (15f * dpiScale) : ((Height - dotSize) * 0.5f);

        using (var halo = new SolidBrush(Color.FromArgb(48, dotColor.R, dotColor.G, dotColor.B)))
        using (var dot = new SolidBrush(dotColor))
        {
            g.FillEllipse(halo, dotX - (haloSize - dotSize) * 0.5f, dotY - (haloSize - dotSize) * 0.5f, haloSize, haloSize);
            g.FillEllipse(dot, dotX, dotY, dotSize, dotSize);
        }

        int leftPad = (int)Math.Round(dotX + dotSize + 8f * dpiScale);
        int rightPad = insetWell ? (int)Math.Round(10f * dpiScale) : 0;
        int topPad = insetWell ? (int)Math.Round(5f * dpiScale) : 0;
        int botPad = insetWell ? (int)Math.Round(4f * dpiScale) : 0;
        Rectangle textRect = new Rectangle(
            leftPad,
            topPad,
            Math.Max(10, Width - leftPad - rightPad),
            Math.Max(10, Height - topPad - botPad));

        Color fg = ForeColor.IsEmpty ? ThemePalette.TextSecondary : ForeColor;
        TextFormatFlags flags = insetWell
            ? (TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak | TextFormatFlags.NoPadding)
            : (TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
        TextRenderer.DrawText(g, Text ?? "", Font, textRect, fg, flags);
    }
}
