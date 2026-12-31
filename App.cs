using System;
using System.IO;
using System.Diagnostics;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using Microsoft.Win32;

namespace SecurityGuard
{
    internal sealed class Guard
    {
        readonly Window window;
        Report report;
        bool busy;
        TextBlock Text(string id) { return (TextBlock)window.FindName(id); }
        Button Button(string id) { return (Button)window.FindName(id); }
        static Brush Ink(string hex) { return (Brush)new BrushConverter().ConvertFromString(hex); }
        static string Display(string value) {
            return Regex.Replace(value,@"[\p{Cf}\p{Cc}]","?");
        }

        internal Guard(string path)
        {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Window.xaml"))
                window=(Window)XamlReader.Load(stream);
            Button("Browse").Click += delegate {
                var dialog = new OpenFileDialog { Title="Choose one file to inspect", DereferenceLinks=false, Filter="All files|*.*" };
                if (dialog.ShowDialog(window)==true) Inspect(dialog.FileName);
            };
            window.DragOver += (o,e) => {
                e.Effects=!busy && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
                e.Handled=true;
            };
            window.Drop += (o,e) => {
                if (busy) return;
                var files=e.Data.GetData(DataFormats.FileDrop) as string[];
                if (files!=null && files.Length==1) Inspect(files[0]);
                else Notify("Drop one file at a time.");
            };
            Button("Copy").Click += delegate {
                try { Clipboard.SetText(report.Hash); Button("Copy").Content="Copied"; }
                catch (Exception) { Notify("Clipboard unavailable. Try again."); }
            };
            Button("Lookup").Click += delegate {
                if (!Confirm("Open VirusTotal in your browser? This shares the file's SHA-256 hash with VirusTotal. It can identify a known file. No file is uploaded.")) return;
                try { Process.Start(new ProcessStartInfo("https://www.virustotal.com/gui/file/"+report.Hash){UseShellExecute=true}); }
                catch (Exception) { Notify("Could not open your browser."); }
            };
            Button("Sandbox").Click += async delegate {
                if (!Confirm("Copy the installer into a new folder under %LOCALAPPDATA%\\Security-Guard\\Sessions and open Windows Sandbox? Only that folder is shared, read-only. Network and clipboard are disabled. The installer will not start automatically. The local copy stays until you remove it.")) return;
                busy=true;
                Actions();
                try { await Task.Run(()=>Checks.OpenSandbox(report)); }
                catch (Exception ex) { Notify("Unable to prepare Sandbox. "+ex.Message); }
                finally { busy=false; Actions(); }
            };
            Actions();
            if (path!=null) window.Loaded += delegate { Inspect(path); };
        }

        void Notify(string msg) { MessageBox.Show(window,msg,"Security Guard",MessageBoxButton.OK,MessageBoxImage.Information); }
        bool Confirm(string msg) {
            return MessageBox.Show(window,msg,"Security Guard",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes;
        }
        void Actions()
        {
            Button("Browse").IsEnabled=!busy;
            Button("Lookup").IsEnabled=Button("Copy").IsEnabled=!busy && report!=null;
            bool available=File.Exists(Checks.SandboxExe);
            Button("Sandbox").IsEnabled=!busy && available && report!=null && report.Clear &&
                Regex.IsMatch(report.FileName,@"\.(exe|msi)$",RegexOptions.IgnoreCase);
            Text("Hint").Text="VirusTotal asks before sharing a hash. "+
                (available ? "Sandbox requires an EXE or MSI with a completed, clear Defender scan." :
                "Windows Sandbox is unavailable on this PC.");
        }

        async void Inspect(string path)
        {
            if (busy) return;
            busy=true;
            report=null;
            Actions();
            Button("Copy").Content="Copy hash";
            var progress=(ProgressBar)window.FindName("Progress");
            progress.Visibility=Visibility.Visible;
            foreach(string field in new[]{"Defender","Signature","Flags","Size","Hash"}) Text(field).Text="—";
            Text("FileLabel").Text=Display(path.Substring(path.LastIndexOf('\\')+1));
            Text("FileLabel").ToolTip=Display(path);
            Text("Status").Foreground=Ink("#77E3C0");
            Text("Status").Text="Reading file";
            Text("Advice").Text="Wait for the report before opening this file.";
            try
            {
                report=await Task.Run(()=>Checks.Inspect(path,
                    s=>window.Dispatcher.Invoke(new Action(()=>Text("Status").Text=s))));
                Text("Defender").Text=report.Defender;
                Text("Signature").Text=report.Signature+(report.Verified ? "  /  "+Display(report.Publisher) : "");
                Text("Flags").Text=report.Notes.Length==0 ? "No filename or header warnings" : report.Notes;
                Text("Size").Text=report.Size.ToString("N0")+" bytes";
                Text("Hash").Text=report.Hash.Insert(32,"\n");
                Text("Status").Text=report.Title;
                Text("Status").Foreground=Ink(!report.Clear ? "#FF998F" :
                    !report.Verified || report.Notes.Length>0 ? "#FFD189" : "#77E3C0");
                Text("Advice").Text=report.Advice;
            }
            catch (Exception ex)
            {
                report=null;
                Text("Status").Text="Scan incomplete";
                Text("Status").Foreground=Ink("#FF998F");
                Text("Advice").Text="Do not open this file. "+Display(ex.Message);
            }
            finally
            {
                progress.Visibility=Visibility.Collapsed;
                busy=false;
                Actions();
            }
        }

        [STAThread]
        public static void Main(string[] args)
        {
            var app=new Application();
            var guard = new Guard(args.Length==1 ? args[0] : null);
            app.Run(guard.window);
        }
    }
}
