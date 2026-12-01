using System;
using System.Drawing;
using System.Windows.Forms;

internal sealed class MinimizeToTray : IDisposable
{
    private readonly Form form;
    private readonly NotifyIcon icon;
    private readonly ContextMenuStrip menu;
    private bool disposed;

    internal MinimizeToTray(Form form)
    {
        this.form = form;
        menu = new ContextMenuStrip();
        menu.Items.Add("打开主窗口", null, delegate { Restore(); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出", null, delegate { form.Close(); });
        icon = new NotifyIcon { Icon = form.Icon ?? SystemIcons.Application, Text = "LoL 资源预读", ContextMenuStrip = menu, Visible = false };
        icon.DoubleClick += delegate { Restore(); };
        form.Resize += OnResize;
    }

    private void OnResize(object sender, EventArgs e)
    {
        if (disposed || form.WindowState != FormWindowState.Minimized) return;
        icon.Visible = true;
        form.Hide();
    }

    private void Restore()
    {
        if (disposed) return;
        form.Show();
        form.WindowState = FormWindowState.Normal;
        form.Activate();
        icon.Visible = false;
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        form.Resize -= OnResize;
        icon.Visible = false;
        icon.Dispose();
        menu.Dispose();
    }
}
