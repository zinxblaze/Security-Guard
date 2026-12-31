using System;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Xml;

namespace SecurityGuard
{
    internal static class Tests
    {
        static void Check(bool success, string label)
        {
            Console.WriteLine((success ? "PASS " : "FAIL ")+label);
            if (!success) throw new Exception(label);
        }

        [STAThread]
        public static int Main()
        {
            try
            {
                Check(!Checks.IsClear(2,"found no threats."),"scan error");
                Check(!Checks.IsClear(0,"Scan finished."),"ambiguous result");
                Check(Checks.IsClear(0,"Scanning a found no threats."),"explicit result");
                Check(Checks.Flags("photo.png.exe",true).Contains("Multiple"),"double extension");
                Check(Checks.Flags("abc\u202Etxt.exe",true).Contains("Invisible"),"direction control");
                Check(Checks.Flags("invoice.pdf",true).Contains("Executable"),"header mismatch");
                Check(Checks.Flags("run.ps1",false).Length>0,"script");
                Check(Checks.Flags("setup.exe",true).Length==0,"normal name");
                foreach (string input in new[]{@"\\example\test\a.exe",@"C:\temp\a.exe:other",@"C:\temp\*.exe"})
                {
                    bool rejected = false;
                    try { Checks.LocalFile(input); } catch (IOException) { rejected=true; }
                    Check(rejected,"unsupported path");
                }
                var xml=new XmlDocument();
                xml.LoadXml(Checks.SandboxConfig(@"C:\A&B\Review"));
                Check(xml.SelectSingleNode("//ReadOnly").InnerText=="true" &&
                    xml.SelectSingleNode("//Networking").InnerText=="Disable" &&
                    xml.SelectSingleNode("//ClipboardRedirection").InnerText=="Disable" &&
                    xml.SelectSingleNode("//HostFolder").InnerText==@"C:\A&B\Review" &&
                    xml.SelectSingleNode("//LogonCommand")==null,"sandbox isolation config");
                string fixture=Path.GetFullPath(@"bin\sample & [one] ' $ test.txt");
                File.WriteAllText(fixture,"abc",new UTF8Encoding(false));
                Report a=Checks.Inspect(fixture,Console.WriteLine);
                Console.WriteLine(a.Defender+" / "+a.Signature);
                Check(a.Clear && !a.Verified && a.Title.Contains("Review"),"unsigned file");
                Check(a.Hash=="BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD","SHA-256");
                Report b=Checks.Inspect(Path.Combine(Environment.SystemDirectory,"notepad.exe"),Console.WriteLine);
                Console.WriteLine(b.Defender+" / "+b.Signature+" / "+b.Publisher);
                Check(b.Clear && b.Verified && b.Publisher.Contains("Microsoft"),"signed Windows file");
                var config=Checks.StageSandbox(b,Path.GetFullPath(@"bin\SandboxTests"));
                xml.Load(config);
                var review=xml.SelectSingleNode("//HostFolder").InnerText;
                var staged=Path.Combine(review,"Installer.exe");
                using(var stream=File.OpenRead(staged))
                    Check(Directory.GetFileSystemEntries(review).Length==1 && Checks.Digest(stream)==b.Hash,
                        "sandbox stages exactly one matching installer");
                bool refused=false;
                try { Checks.StageSandbox(new Report { Clear=false,FileName=b.FileName },Path.GetFullPath("bin")); }
                catch(IOException) { refused=true; }
                Check(refused,"sandbox refuses unconfirmed scan");
                var app=new Application();
                var guard=new Guard(null);
                var w=(Window)typeof(Guard).GetField("window",BindingFlags.NonPublic|BindingFlags.Instance).GetValue(guard);
                Check(!((Button)w.FindName("Lookup")).IsEnabled && !((Button)w.FindName("Sandbox")).IsEnabled,"initial actions");
                var content=(FrameworkElement)w.Content;
                content.Measure(new Size(665,640));
                content.Arrange(new Rect(0,0,665,640));
                content.UpdateLayout();
                var image = new RenderTargetBitmap(665,640,96,96,PixelFormats.Pbgra32);
                image.Render(content);
                var png=new PngBitmapEncoder();
                png.Frames.Add(BitmapFrame.Create(image));
                using (var stream=File.Create(@"bin\preview.png")) png.Save(stream);
                return 0;
            }
            catch(Exception e) { Console.WriteLine(e); return 1; }
        }
    }
}
