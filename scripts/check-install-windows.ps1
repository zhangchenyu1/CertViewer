param(
    [Parameter(Mandatory)] [string] $PackageDirectory,
    [Parameter(Mandatory)] [string] $Version
)

$ErrorActionPreference = 'Stop'
Get-ComputerInfo -Property WindowsProductName, OsName, OsBuildNumber, OsArchitecture
Write-Output ('Host architecture: ' + [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture)
$installer = Get-Item -LiteralPath (Join-Path $PackageDirectory "CertViewer-$Version-windows-x64.exe")
Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256
$signature = Get-AuthenticodeSignature -LiteralPath $installer.FullName
Write-Output "Installer Authenticode status: $($signature.Status)"

$destination = Join-Path $env:RUNNER_TEMP "CertViewer-$Version"
if (Test-Path -LiteralPath $destination) {
    throw 'Test install directory already exists'
}
$installation = Start-Process -FilePath $installer.FullName -ArgumentList @('/S', "/D=$destination") -PassThru -Wait
if ($installation.ExitCode -ne 0) {
    throw "NSIS exited with code $($installation.ExitCode)"
}

$binary = Get-Item -LiteralPath (Join-Path $destination 'certviewer.exe')
$reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($binary.FullName))
try {
    $reader.BaseStream.Position = 0x3c
    $peOffset = $reader.ReadInt32()
    $reader.BaseStream.Position = $peOffset
    if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) {
        throw 'Expected an x64 PE executable'
    }
    Write-Output 'Installed application architecture: x64'
} finally {
    $reader.Dispose()
}
$signature = Get-AuthenticodeSignature -LiteralPath $binary.FullName
Write-Output "Installed executable Authenticode status: $($signature.Status)"
$viewer = Start-Process -FilePath $binary.FullName -PassThru
try {
    $deadline = (Get-Date).AddSeconds(45)
    do {
        $viewer.Refresh()
        if ($viewer.HasExited) {
            throw "CertViewer exited with code $($viewer.ExitCode) before opening its window"
        }
        if ($viewer.MainWindowHandle -ne [IntPtr]::Zero -and $viewer.MainWindowTitle.StartsWith('CertViewer')) {
            Write-Output "NSIS installation and launch succeeded: $($viewer.MainWindowTitle)"
            exit 0
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    throw 'Timed out waiting for the main window'
} finally {
    $viewer.Refresh()
    if (-not $viewer.HasExited) {
        Stop-Process -Id $viewer.Id
    }
}
