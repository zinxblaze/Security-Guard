param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$target = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Security-Guard'
$app = Join-Path $target 'Security-Guard.exe'
$shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'Security Guard.lnk'
$subkey = 'Software\Classes\*\shell\SecurityGuard'
$hkcu = [Microsoft.Win32.Registry]::CurrentUser
$shell = New-Object -ComObject WScript.Shell
$existing = $hkcu.OpenSubKey($subkey)
if ($existing) {
    $owner = $existing.GetValue('SecurityGuardPath')
    $existing.Close()
    if ($owner -ne $app) { throw 'Existing menu entry belongs to another installation.' }
}
if ((Test-Path -LiteralPath $shortcut) -and $shell.CreateShortcut($shortcut).TargetPath -ne $app) {
    throw 'Existing shortcut belongs to another installation.'
}
if ($Uninstall) {
    if ($existing) { $hkcu.DeleteSubKeyTree($subkey) }
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut }
    if (Test-Path -LiteralPath $app) { Remove-Item -LiteralPath $app }
    Write-Output 'Uninstalled. Any Sandbox session copies remain under %LOCALAPPDATA%\Security-Guard\Sessions.'
    return
}
if ((Test-Path -LiteralPath $app) -and !$existing) { throw 'An unmanaged executable already exists at the target path.' }
& "$PSScriptRoot\Build.ps1"
New-Item -ItemType Directory -Force -Path $target | Out-Null
Copy-Item -LiteralPath "$PSScriptRoot\bin\Security-Guard.exe" -Destination $app -Force
$link = $shell.CreateShortcut($shortcut)
$link.TargetPath = $app
$link.WorkingDirectory = $target
$link.IconLocation = "$app,0"
$link.Description = 'Check a download before opening it'
$link.Save()
$key = $hkcu.CreateSubKey($subkey)
$key.SetValue('SecurityGuardPath',$app)
$key.SetValue('','Scan with Security Guard')
$key.SetValue('Icon','"'+$app+'",0')
$key.SetValue('MultiSelectModel','Single')
$command = $key.CreateSubKey('command')
$command.SetValue('','"'+$app+'" "%1"')
$command.Close()
$key.Close()
Write-Output "Installed $app"
