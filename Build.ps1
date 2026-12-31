param([switch]$Test)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$framework = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$compiler = "$framework\csc.exe"
if (!(Test-Path -LiteralPath $compiler)) { throw 'Requires Windows with .NET Framework 4.8.' }
New-Item -ItemType Directory -Force bin | Out-Null
Add-Type -AssemblyName System.Drawing
$bmp = [System.Drawing.Bitmap]::new(128,128)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = 'AntiAlias'
$g.Clear([System.Drawing.Color]::Transparent)
$mint = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(119,227,192))
$navy = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(16,25,33),12)
$g.FillPolygon($mint,[System.Drawing.Point[]]@('64,2','117,22','116,65','106,90','89,109','64,126','39,109','22,90','12,65','11,22'))
$g.DrawLines($navy,[System.Drawing.Point[]]@('36,59','56,78','94,39'))
$icon = [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
$out = [IO.File]::Create("$PSScriptRoot\bin\Guard.ico")
try { $icon.Save($out) } finally { $out.Dispose(); $icon.Dispose(); $g.Dispose(); $bmp.Dispose(); $mint.Dispose(); $navy.Dispose() }
$refs = @("/r:$framework\WPF\PresentationFramework.dll","/r:$framework\WPF\PresentationCore.dll","/r:$framework\WPF\WindowsBase.dll",'/r:System.Xaml.dll')
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /out:bin\Security-Guard.exe /win32icon:bin\Guard.ico '/resource:Window.xaml,Window.xaml' @refs Checks.cs App.cs
if ($LASTEXITCODE) { throw 'Build failed' }
if ($Test) {
    & $compiler /nologo /platform:x64 /out:bin\Tests.exe /main:SecurityGuard.Tests '/resource:Window.xaml,Window.xaml' @refs Checks.cs App.cs Tests.cs
    if ($LASTEXITCODE) { throw 'Test build failed' }
    & "$PSScriptRoot\bin\Tests.exe"
    if ($LASTEXITCODE) { throw 'Tests failed' }
}
