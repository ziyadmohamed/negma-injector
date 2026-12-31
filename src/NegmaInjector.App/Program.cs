namespace NegmaInjector.App;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        using var mutex = new Mutex(true, "NegmaInjectorSingleInstance", out bool first);
        if (!first)
        {
            MessageBox.Show("Negma Injector is already running. Use the open window; two copies would fight over ports and the TUN.",
                "Negma Injector", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}
