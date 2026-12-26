# Firebreak installer for Windows.
#
#   irm https://raw.githubusercontent.com/ghostpsalm/Firebreak/main/install/install.ps1 | iex
#
# Installs the latest release to %ProgramFiles%\Firebreak and adds a Start
# Menu shortcut. Firebreak requires administrator rights by design -- every
# read in its evidence loop (Security log, audit policy, WFP filter table) is
# admin-bound -- so the shortcut is marked "Run as administrator" and
# prompts via UAC when launched. (The executable itself is asInvoker, so
# that `firebreak --version` and `--help` answer without a prompt; any other
# run from an unelevated shell asks for elevation and relays its output.)
#
# The release signature is verified when minisign is available. When it is
# not, the download is compared against the SHA-256 digest GitHub publishes
# for the release asset, and a mismatch aborts. That proves the file arrived
# intact, not that Firebreak's author signed it, and the output says which
# check ran. If neither is possible the install continues but says so and
# prints the SHA-256.
#
#   -Prefix <dir>   install directory (default %ProgramFiles%\Firebreak)
#   -NoShortcut     skip the Start Menu shortcut
#   -Uninstall      remove the install directory and the shortcut

[CmdletBinding()]
param(
    [string] $Prefix = (Join-Path $env:ProgramFiles 'Firebreak'),
    [switch] $NoShortcut,
    [switch] $Uninstall
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Repo   = 'ghostpsalm/Firebreak'
$Asset  = 'firebreak.exe'
# Same key pinned in the binary as TRUSTED_PUBLIC_KEY.
$PubKey = 'RWQqalkBegJ2f0SS5E5JvOJX6WnuZfhaCKYiSdOrmugiiZoufxFMTplC'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this in an elevated PowerShell -- it installs to $Prefix. (Start menu -> Windows PowerShell -> Run as administrator)"
    }
}

$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Firebreak.lnk'

Assert-Admin

if ($Uninstall) {
    if (Test-Path $shortcut) { Remove-Item $shortcut -Force }
    if (Test-Path $Prefix)   { Remove-Item $Prefix -Recurse -Force }
    Write-Host "Removed Firebreak. Collected data in %ProgramData%\firebreak was left alone."
    return
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("firebreak-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    # Ask which release is latest first and download that exact tag, so the
    # digest below describes the file fetched even if a release is published
    # in between. If the API cannot be reached, fall back to the
    # latest-release redirect, which has no digest to compare.
    $base = "https://github.com/$Repo/releases/latest/download"
    $digest = $null
    $tag = 'latest'
    try {
        $release = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$Repo/releases/latest"
        if ($release.tag_name) {
            $tag = $release.tag_name
            $base = "https://github.com/$Repo/releases/download/$tag"
            $published = @($release.assets | Where-Object { $_.name -eq $Asset })[0].digest
            if ($published -match '^sha256:([0-9a-f]{64})$') { $digest = $Matches[1] }
        }
    } catch { }
    Write-Host "Downloading Firebreak $tag..."
    $exe = Join-Path $tmp $Asset
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$Asset" -OutFile $exe
    $sig = "$exe.minisig"
    try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$Asset.minisig" -OutFile $sig } catch { $sig = $null }

    $minisign = Get-Command minisign -ErrorAction SilentlyContinue
    if ($minisign -and $sig) {
        Write-Host 'Verifying the signature...'
        $pub = Join-Path $tmp 'firebreak.pub'
        Set-Content -Path $pub -Value @('untrusted comment: firebreak', $PubKey) -Encoding ascii
        & $minisign.Source verify -p $pub -x $sig -m $exe | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "The download did NOT verify against Firebreak's signing key - refusing to install it. Do not run the downloaded file."
        }
        Write-Host 'Signature verified.'
    } else {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLower()
        Write-Host ''
        if ($digest) {
            if ($hash -ne $digest) {
                throw "The download does NOT match the SHA-256 GitHub publishes for $tag ($digest) - refusing to install it. Do not run the downloaded file."
            }
            Write-Host 'DIGEST MATCHED (signature not checked): the download matches the SHA-256'
            Write-Host "GitHub publishes for $tag. That proves it arrived intact. It does not"
            Write-Host "prove Firebreak's author signed it: install minisign for that check."
        } else {
            Write-Host 'NOT VERIFIED: minisign is not installed and GitHub published no digest'
            Write-Host 'to compare, so nothing was checked. The download came over HTTPS.'
            Write-Host "SHA-256 of what was downloaded - compare it against the release page:"
            Write-Host "  $hash"
        }
        Write-Host ''
    }

    New-Item -ItemType Directory -Path $Prefix -Force | Out-Null
    $target = Join-Path $Prefix $Asset
    Copy-Item $exe $target -Force
    Write-Host "Installed $target"

    if (-not $NoShortcut) {
        $ws = New-Object -ComObject WScript.Shell
        $lnk = $ws.CreateShortcut($shortcut)
        $lnk.TargetPath = $target
        $lnk.WorkingDirectory = $Prefix
        $lnk.Description = 'Firewall rule-usage auditor - observe first, enforce with confidence'
        $lnk.Save()
        # The RunAs flag (LinkFlags 0x00002000: byte 0x15, bit 0x20) starts
        # the app elevated straight from the shortcut, rather than unelevated
        # and then asking.
        $bytes = [System.IO.File]::ReadAllBytes($shortcut)
        $bytes[0x15] = $bytes[0x15] -bor 0x20
        [System.IO.File]::WriteAllBytes($shortcut, $bytes)
        Write-Host "Added a Start Menu shortcut."
    }

    Write-Host ''
    Write-Host 'Firebreak is installed. It runs elevated by design, so launching it'
    Write-Host 'prompts for administrator rights.'
}
finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
