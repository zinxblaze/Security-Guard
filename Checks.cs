using System;
using System.IO;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Security;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SecurityGuard
{
    internal sealed class Report
    {
        public string FileName, Hash, Signature, Publisher, Defender, Notes;
        public long Size;
        public bool Clear, Verified;
        public string Title {
            get {
                if (!Clear) return "Stop and check Windows Security";
                if (!Verified || Notes.Length != 0) return "Review before opening";
                return "No threats reported";
            }
        }
        public string Advice {
            get {
                if (!Clear) return "Do not run this file. Check Protection history and repeat the scan.";
                if (!Verified) return "Confirm the source and compare the hash with the publisher's official release.";
                if (Notes.Length != 0) return "Check the file type and publisher before you decide what to do.";
                return "Confirm the publisher is the one you expected. A scan cannot guarantee safety.";
            }
        }
    }

    internal static class Checks
    {
        internal static readonly string SystemDir = Environment.SystemDirectory;
        internal static readonly string SandboxExe = Path.Combine(SystemDir, "WindowsSandbox.exe");
        internal static string LocalFile(string input)
        {
            if (string.IsNullOrEmpty(input) || !Regex.IsMatch(input, @"^[A-Za-z]:\\") ||
                input.IndexOf(':', 2) >= 0 || input.IndexOfAny(new char[]{'"','*','?'}) >= 0 ||
                Regex.IsMatch(input, @"[. ](?:\\|$)"))
                throw new IOException("Choose a local file with a standard Windows path.");
            var path = Path.GetFullPath(input);
            if (new DriveInfo(Path.GetPathRoot(path)).DriveType != DriveType.Fixed)
                throw new IOException("Save the file to a local fixed drive first.");
            for (var current = path; current != null; current = Path.GetDirectoryName(current))
            {
                var attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Links and cloud placeholders are unsupported. Choose a local copy.");
                if (current == path && (attrs & FileAttributes.Directory) != 0)
                    throw new IOException("Choose one file, not a folder.");
            }
            return path;
        }

        internal static string Digest(Stream stream)
        {
            stream.Position = 0;
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
        }

        internal static string Flags(string name, bool mz)
        {
            var flags = new List<string>();
            string ext = Path.GetExtension(name).ToLowerInvariant();
            if (Regex.IsMatch(name, @"[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]"))
                flags.Add("Invisible or redirected text in name");
            if (Regex.IsMatch(name, @"(?i)\.(pdf|docx?|xlsx?|png|jpe?g|gif|txt|mp[34]|zip|rtf|csv|html?)\s*\.[^.]+$"))
                flags.Add("Multiple extensions");
            if (mz && !new[]{".exe",".dll",".sys",".scr",".com",".cpl",".ocx"}.Contains(ext))
                flags.Add("Executable header under another extension");
            if (new[]{".lnk",".url",".bat",".cmd",".js",".jse",".ps1",".vbs",".vbe",".wsf",".hta",".scr",".reg",".cpl",".chm",".msi",".docm",".xlsm"}.Contains(ext))
                flags.Add("Can run code or change settings");
            if (new[]{".zip",".7z",".rar",".iso",".img",".cab",".gz"}.Contains(ext))
                flags.Add("Container: check extracted files separately");
            return string.Join("  /  ",flags);
        }

        // Only launch known Windows tools. Never interpolate a selected path into shell code.
        static Tuple<int,string> Run(string exe, string args, string file, int seconds)
        {
            var start = new ProcessStartInfo(exe,args) {
                UseShellExecute=false, CreateNoWindow=true, WorkingDirectory=SystemDir,
                RedirectStandardOutput=true, RedirectStandardError=true
            };
            start.EnvironmentVariables["SG_TARGET"] = file;
            start.EnvironmentVariables["PSModulePath"] = Path.Combine(SystemDir,@"WindowsPowerShell\v1.0\Modules");
            using (Process p = Process.Start(start))
            {
                Task<string> output = p.StandardOutput.ReadToEndAsync();
                Task<string> errors = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(seconds*1000))
                {
                    try { p.Kill(); } catch (Exception) { }
                    throw new TimeoutException();
                }
                if (!Task.WaitAll(new Task[]{output,errors},5000)) throw new TimeoutException();
                return Tuple.Create(p.ExitCode,output.Result.Trim());
            }
        }

        static void Verify(Report r)
        {
            r.Signature = "Signature check unavailable";
            const string script = @"$ErrorActionPreference='Stop'
$s=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:SG_TARGET
[Console]::WriteLine($s.Status.ToString())
if($s.Status -eq 'Valid' -and $s.SignerCertificate){
  $n=$s.SignerCertificate.GetNameInfo('SimpleName',$false)
  [Console]::WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($n)))
}";
            string cmd = "-NoLogo -NoProfile -NonInteractive -Command \"" + script + "\"";
            var check = Run(Path.Combine(SystemDir,@"WindowsPowerShell\v1.0\powershell.exe"),cmd,r.FileName,40);
            if (check.Item1 != 0) return;
            var lines = check.Item2.Split(new char[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length == 0) return;
            switch(lines[0])
            {
                case "Valid":
                    if (lines.Length != 2) return;
                    r.Publisher = Encoding.UTF8.GetString(Convert.FromBase64String(lines[1]));
                    if (string.IsNullOrWhiteSpace(r.Publisher)) return;
                    r.Signature = "Valid";
                    r.Verified = true;
                    break;
                case "NotSigned": r.Signature="Unsigned"; break;
                case "HashMismatch": r.Signature="Invalid: contents changed"; break;
                case "NotTrusted": r.Signature="Untrusted signature"; break;
                case "NotSupportedFileFormat": r.Signature="Unsupported file type"; break;
                default: r.Signature="Could not verify";
                    break;
            }
        }

        internal static bool IsClear(int code,string output)
        {
            // A zero exit code alone can also mean remediation succeeded.
            return code == 0 && output.TrimEnd().EndsWith(" found no threats.",StringComparison.OrdinalIgnoreCase);
        }

        static void Scan(Report r)
        {
            var platform = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                @"Microsoft\Windows Defender\Platform");
            var tool = Path.Combine(platform,@"CurrentVersion\MpCmdRun.exe");
            if (!File.Exists(tool))
                tool = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    @"Windows Defender\MpCmdRun.exe");
            if (!File.Exists(tool)) { r.Defender="Microsoft Defender unavailable"; return; }
            var result = Run(tool,"-Scan -ScanType 3 -File \""+r.FileName+"\" -DisableRemediation",r.FileName,180);
            r.Clear = IsClear(result.Item1,result.Item2);
            if (r.Clear) r.Defender="No threats reported";
            else if (result.Item1 == 2) r.Defender="Threat or scan error (2)";
            else r.Defender="Unconfirmed scan (code "+result.Item1+")";
        }

        internal static Report Inspect(string path,Action<string> progress)
        {
            var r = new Report { FileName=LocalFile(path) };
            using (var stream = File.Open(r.FileName,FileMode.Open,FileAccess.Read,FileShare.Read))
            {
                r.Size=stream.Length;
                r.Notes=Flags(Path.GetFileName(r.FileName),stream.ReadByte()==77 && stream.ReadByte()==90);
                if (r.Size==0) throw new IOException("The file is empty. Check that the download finished.");
                progress("Calculating SHA-256");
                r.Hash=Digest(stream);
                progress("Checking the publisher");
                try { Verify(r); } catch (Exception) { r.Signature="Signature check unavailable"; }
                progress("Scanning with Microsoft Defender");
                try { Scan(r); }
                catch (TimeoutException) { r.Defender="Scan timed out"; }
                catch (Exception) { r.Defender="Scan unavailable"; }
            }
            return r;
        }

        internal static string SandboxConfig(string directory)
        {
            if (directory.Contains("%")) throw new IOException("Sandbox path contains an environment variable.");
            return @"<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <AudioInput>Disable</AudioInput>
  <vGPU>Disable</vGPU>
  <MappedFolders><MappedFolder><HostFolder>"+SecurityElement.Escape(directory)+@"</HostFolder>
  <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Review</SandboxFolder>
  <ReadOnly>true</ReadOnly></MappedFolder></MappedFolders>
</Configuration>";
        }

        // .NET Framework's path validation rejects NTFS alternate stream names.
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);

        static void MarkDownload(string copy)
        {
            const uint genericWrite=0x40000000, createAlways=2;
            using (var handle=CreateFileW(copy+":Zone.Identifier",genericWrite,0,IntPtr.Zero,
                                         createAlways,0,IntPtr.Zero))
            {
                if (handle.IsInvalid)
                    throw new IOException("Could not mark the staged download. Windows error "+Marshal.GetLastWin32Error());
                using (var stream=new FileStream(handle,FileAccess.Write))
                {
                    var zone=Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\n");
                    stream.Write(zone,0,zone.Length);
                }
            }
        }

        internal static string StageSandbox(Report report,string sessions)
        {
            if (!report.Clear) throw new IOException("A clear Defender result is required.");
            var ext = Path.GetExtension(report.FileName).ToLowerInvariant();
            if (ext != ".exe" && ext != ".msi") throw new IOException("Only EXE and MSI files are supported.");
            string root = Path.Combine(sessions,Guid.NewGuid().ToString("N"));
            string folder=Path.Combine(root,"Review");
            string xml=SandboxConfig(folder);
            Directory.CreateDirectory(folder);
            var copy=Path.Combine(folder,"Installer"+ext);
            using (var source=File.OpenRead(LocalFile(report.FileName)))
            using (var dest=new FileStream(copy,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None))
            {
                source.CopyTo(dest);
                if (Digest(dest)!=report.Hash) throw new IOException("The installer changed. Scan it again.");
            }
            MarkDownload(copy);
            var config=Path.Combine(root,"Review.wsb");
            File.WriteAllText(config,xml,Encoding.UTF8);
            return config;
        }

        internal static void OpenSandbox(Report report)
        {
            if (!File.Exists(SandboxExe)) throw new IOException("Sandbox unavailable.");
            var sessions=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Security-Guard","Sessions");
            string config=StageSandbox(report,sessions);
            Process.Start(new ProcessStartInfo(SandboxExe,"\""+config+"\""){UseShellExecute=false,WorkingDirectory=SystemDir});
        }
    }
}
