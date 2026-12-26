<#
.SYNOPSIS
  deconstruct installer for Windows — opt-in by design.
.DESCRIPTION
  Default: builds and installs deconstruct.exe to %USERPROFILE%\.local\bin only.
  No CLI skill directory is touched unless you pass its explicit flag.
.EXAMPLE
  .\install.ps1
  .\install.ps1 -WithTools -Claude
  .\install.ps1 -CC -Claude -Codex -OpenCode -Gemini -Freebuff
#>
param(
  [string]$Prefix = "$env:USERPROFILE\.local\bin",
  [switch]$WithTools,
  [switch]$NoBuild,
  [switch]$CC,
  [switch]$Claude,
  [switch]$Codex,
  [switch]$OpenCode,
  [switch]$Gemini,
  [switch]$Freebuff,
  [switch]$AllSkills
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Bin = Join-Path $Root 'target\release\deconstruct.exe'

Write-Host '[1/4] Building release binary...'
if (-not $NoBuild) {
  Push-Location $Root
  try { cargo build --release --quiet } catch {
    if (-not (Test-Path $Bin)) {
      Write-Error 'Rust toolchain required: https://rustup.rs'
      exit 1
    }
    Write-Host '    cargo build failed; using existing target/release/deconstruct.exe'
  }
  Pop-Location
}
if (-not (Test-Path $Bin)) { Write-Error "Missing $Bin"; exit 1 }

Write-Host "[2/4] Installing binary to $Prefix..."
New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
Copy-Item -Force $Bin (Join-Path $Prefix 'deconstruct.exe')

if ($WithTools) {
  Write-Host '[3/4] Installing optional specialist tools...'
  foreach ($pkg in @('BurntSushi.ripgrep.MSVC', 'UPX.UPX', '7zip.7zip', 'GhidraSRE.Ghidra')) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
      winget install -e --id $pkg --accept-source-agreements --accept-package-agreements | Out-Null
    }
  }
  if (Get-Command python -ErrorAction SilentlyContinue) {
    python -m pip install -q lief frida-tools pyelftools capstone unicorn
  }
  if (Get-Command npm -ErrorAction SilentlyContinue) {
    npm install -g --silent @electron/asar webcrack prettier
  }
} else {
  Write-Host '[3/4] Skipping optional tools (pass -WithTools to install them).'
}

$targets = @()
if ($CC -or $AllSkills) { $targets += "$env:USERPROFILE\.commandcode\skills\deconstruct" }
if ($Claude -or $AllSkills) { $targets += "$env:USERPROFILE\.claude\skills\deconstruct" }
if ($Codex -or $AllSkills) { $targets += "$env:USERPROFILE\.codex\skills\deconstruct" }
if ($OpenCode -or $AllSkills) { $targets += "$env:USERPROFILE\.config\opencode\skills\deconstruct" }
if ($Gemini -or $AllSkills) { $targets += "$env:USERPROFILE\.gemini\skills\deconstruct" }
if ($Freebuff -or $AllSkills) { $targets += "$env:USERPROFILE\.freebuff\skills\deconstruct" }

if ($targets.Count -gt 0) {
  Write-Host '[4/4] Registering skill in explicitly selected CLIs...'
  foreach ($dest in $targets) {
    New-Item -ItemType Directory -Force -Path "$dest\modules", "$dest\scripts", "$dest\bin" | Out-Null
    Copy-Item -Force (Join-Path $Root 'SKILL.md') "$dest\SKILL.md"
    Copy-Item -Force (Join-Path $Root 'registry.toml'), (Join-Path $Root 'signatures.toml') $dest
    Copy-Item -Force (Join-Path $Root 'modules\*.md') "$dest\modules\"
    Copy-Item -Force (Join-Path $Root 'scripts\*.py') "$dest\scripts\"
    Copy-Item -Force $Bin "$dest\bin\deconstruct.exe"
    Write-Host "    registered: $dest"
  }
} else {
  Write-Host '[4/4] No CLI skill registration (pass -CC, -Claude, -Codex, -OpenCode, -Gemini, -Freebuff, or -AllSkills).'
}

Write-Host "Done. Run 'deconstruct doctor' to check tool availability."
