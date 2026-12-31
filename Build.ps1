param([switch]$Test)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$framework = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$compiler = "$framework\csc.exe"
if (!(Test-Path -LiteralPath $compiler)) { throw 'Requires Windows with .NET Framework 4.8.' }
New-Item -ItemType Directory -Force bin | Out-Null
$refs = @("/r:$framework\WPF\PresentationFramework.dll","/r:$framework\WPF\PresentationCore.dll","/r:$framework\WPF\WindowsBase.dll",'/r:System.Xaml.dll')
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /out:bin\Security-Guard.exe /win32icon:Guard.ico '/resource:Window.xaml,Window.xaml' @refs Checks.cs App.cs
if ($LASTEXITCODE) { throw 'Build failed' }
if ($Test) {
    & $compiler /nologo /platform:x64 /out:bin\Tests.exe /main:SecurityGuard.Tests '/resource:Window.xaml,Window.xaml' @refs Checks.cs App.cs Tests.cs
    if ($LASTEXITCODE) { throw 'Test build failed' }
    & "$PSScriptRoot\bin\Tests.exe"
    if ($LASTEXITCODE) { throw 'Tests failed' }
}
