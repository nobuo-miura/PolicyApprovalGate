# Check that a published release installs with install.ps1, without touching
# the everyday installation.
#
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify-install.ps1 -Tag vX.Y.Z -PinnedTag vX.Y.W
#
# The installer from this checkout runs twice: once without a version, which
# must pick Tag as the newest published release, and once with
# -Version PinnedTag. PinnedTag must be another published release, such as the
# previous one: if it were Tag, an installer that ignored -Version would still
# install the expected binary and pass.
# Each run gets a fresh temporary USERPROFILE and no POLICYGATE_CONFIG, because
# the installer replaces the binary under ~\.policygate\bin and its `init`
# writes the configuration to POLICYGATE_CONFIG when set, or under USERPROFILE
# otherwise.
#
# ASCII only, for the same reason as install.ps1: Windows PowerShell 5.1 reads
# a BOM-less UTF-8 script as ANSI.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Tag,
    [Parameter(Mandatory = $true)]
    [string]$PinnedTag
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Fail($message) {
    [Console]::Error.WriteLine("verify-install.ps1: $message")
    exit 1
}

if ($PinnedTag -ceq $Tag) {
    Fail 'PinnedTag must differ from Tag, or an ignored -Version goes unnoticed'
}

$Installer = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$Work = Join-Path ([IO.Path]::GetTempPath()) ('policygate-verify-' + [Guid]::NewGuid())
$SavedProfile = $env:USERPROFILE
$SavedConfig = $env:POLICYGATE_CONFIG

function Test-Install([string]$Label, [string]$Want, [string[]]$InstallerArgs) {
    $profileDir = Join-Path $Work $Label
    New-Item -ItemType Directory -Path $profileDir -Force | Out-Null
    # The child PowerShell inherits these, and so does the init it runs.
    $env:USERPROFILE = $profileDir
    Remove-Item -Path Env:POLICYGATE_CONFIG -ErrorAction SilentlyContinue

    Write-Host "== install.ps1 $InstallerArgs (USERPROFILE=$profileDir)"
    # Only stdout is captured: under the Stop preference, Windows PowerShell 5.1
    # turns a native command's redirected stderr into a terminating error. The
    # installer's error messages go to stderr and still reach the console.
    $output = @(& powershell -NoProfile -ExecutionPolicy Bypass -File $Installer @InstallerArgs)
    $code = $LASTEXITCODE
    $output | ForEach-Object { Write-Host $_ }
    if ($code -ne 0) {
        Fail "install.ps1 exited with $code ($Label run)"
    }

    # A zero exit alone does not show that the download was checked.
    $lines = @($output | ForEach-Object { "$_".TrimEnd() })
    if (-not ($lines -ccontains 'install.ps1: checksum verified')) {
        Fail "install.ps1 did not report a verified checksum ($Label run)"
    }

    $bin = Join-Path $profileDir '.policygate\bin\policygate.exe'
    $versionOutput = & $bin version
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Fail "policygate version exited with $code ($Label run)"
    }
    $got = ($versionOutput | Out-String).Trim()
    # -cne: tags are compared case-sensitively, as the release URLs are.
    if ($got -cne $Want) {
        Fail "the $Label run installed $got, expected $Want"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $profileDir '.policygate\config.yaml') -PathType Leaf)) {
        Fail 'init did not create the configuration in the temporary USERPROFILE'
    }
    Write-Host ''
}

try {
    Test-Install 'latest' $Tag @()
    Test-Install 'pinned' $PinnedTag @('-Version', $PinnedTag)
    Write-Host "verify-install.ps1: $Tag installs as the newest release, and -Version installs $PinnedTag"
} finally {
    $env:USERPROFILE = $SavedProfile
    if ($null -ne $SavedConfig) {
        $env:POLICYGATE_CONFIG = $SavedConfig
    }
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
