# Security Guard

A small Windows desktop app for checking a download before you open it. Right-click a file, choose **Show more options → Scan with Security Guard**, or drag it into the window.

![Security Guard window](Preview.png)

## What it checks

- Requests a single-file [Microsoft Defender custom scan](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus) with scan remediation disabled. Existing real-time protection and cloud policies still apply.
- Uses Windows Authenticode verification and displays the signer when Windows trusts the signature.
- Looks for misleading extensions, invisible text, unexpected executable headers and formats that can run code.
- Calculates a SHA-256 digest so you can compare it with a publisher's release. **Check VirusTotal** asks before opening a hash lookup in the default browser. A hash can identify a file. Security Guard never uploads the file to VirusTotal.

## Install from source

Use Windows 11 x64, .NET Framework 4.8, Microsoft Defender Antivirus and PowerShell 7. Windows PowerShell 5.1 is used for the built-in signature cmdlet. There are no package downloads, services, startup tasks or administrator prompts. Review the source before running scripts.

```powershell
git clone https://github.com/zinxblaze/Security-Guard.git
Set-Location Security-Guard
.\Install.ps1
```

This compiles the unsigned executable into `bin`, copies it to `%LOCALAPPDATA%\Programs\Security-Guard`, and registers a per-user Start shortcut and Explorer menu command under `HKCU\Software\Classes\*\shell\SecurityGuard`. Close the app before upgrading or uninstalling. Run `.\Install.ps1 -Uninstall` from the checkout to remove these integrations and the installed executable.

For a portable build run `.\Build.ps1` and open `bin\Security-Guard.exe`. Run `.\Build.ps1 -Test` to exercise the checks, scan a benign text fixture and Windows Notepad, and render the initial window. The integration tests require a functioning English-output Defender installation.

## Reading the result

| Message | What to do |
| --- | --- |
| No threats reported | Verify the publisher and download source. A trusted signature cannot guarantee safety. |
| Review before opening | Check the type, source and hash. An unsigned file can be legitimate. |
| Stop and check Windows Security / Scan incomplete | Keep the file closed. Check Defender status and Protection history. An error is not proof of infection. |

The scanner requires a zero exit code **and** an explicit English “found no threats” message. Localized or unexpected results are treated as unconfirmed. This is an on-demand check, not an installation blocker. A file can change after the report. Recheck it if it changes. Scan extracted files separately. Only regular files on local fixed drives are supported. Links, reparse points, alternate streams and network paths are rejected.

## Optional Windows Sandbox

When [Windows Sandbox](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/) is installed, **Open Sandbox** is available for EXE and MSI files after a clear Defender result. Confirm to stage a hash-checked copy named Installer.exe or Installer.msi. A [custom configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file) shares just the new Review folder read-only, with networking, clipboard, microphone and vGPU disabled. No logon command is configured.

Open **Review** on the sandbox desktop to inspect the file. Do not enter credentials there. Installers requiring internet, companion files or the original filename may not work. The host copy remains in `%LOCALAPPDATA%\Security-Guard\Sessions` after closing Sandbox. Remove unneeded session folders manually without opening the installer on the host. Sandbox is optional and is never enabled by this app.
