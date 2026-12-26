#!/usr/bin/env bash
# deconstruct installer — opt-in by design, works on Linux, macOS, and BSD.
# Default: build + install the binary to ~/.local/bin only.
# Nothing else is touched unless you pass explicit flags.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${DECONSTRUCT_PREFIX:-${HOME}/.local/bin}"
WITH_TOOLS=0
NO_BUILD=0
SKILL_TARGETS=()

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

  (no flags)       Build and install the `deconstruct` binary to ~/.local/bin only
  --prefix DIR     Install binary to DIR instead of ~/.local/bin
  --no-build       Install an already-built target/release/deconstruct without rebuilding
  --with-tools     Install optional specialist RE tools using the host package manager
  --cc             Register skill in Command Code (~/.commandcode/skills/deconstruct)
  --claude         Register skill in Claude Code (~/.claude/skills/deconstruct)
  --codex          Register skill in Codex (~/.codex/skills/deconstruct)
  --opencode       Register skill in OpenCode (~/.config/opencode/skills/deconstruct)
  --gemini         Register skill in Gemini CLI (~/.gemini/skills/deconstruct)
  --freebuff       Register skill in Freebuff (~/.freebuff/skills/deconstruct)
  --all-skills     Explicitly register in every supported CLI
  -h, --help       Show this help

Supported hosts: any Linux distro (apt/dnf/pacman/zypper/apk/xbps/nix),
macOS (brew), FreeBSD/OpenBSD/NetBSD (pkg/pkgin/pkg_add). Windows: install.ps1.
No CLI config is modified unless you explicitly select it with a flag above.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --no-build) NO_BUILD=1; shift ;;
    --with-tools) WITH_TOOLS=1; shift ;;
    --cc) SKILL_TARGETS+=("${HOME}/.commandcode/skills/deconstruct"); shift ;;
    --claude) SKILL_TARGETS+=("${HOME}/.claude/skills/deconstruct"); shift ;;
    --codex) SKILL_TARGETS+=("${HOME}/.codex/skills/deconstruct"); shift ;;
    --opencode) SKILL_TARGETS+=("${HOME}/.config/opencode/skills/deconstruct"); shift ;;
    --gemini) SKILL_TARGETS+=("${HOME}/.gemini/skills/deconstruct"); shift ;;
    --freebuff) SKILL_TARGETS+=("${HOME}/.freebuff/skills/deconstruct"); shift ;;
    --all-skills)
      SKILL_TARGETS+=(
        "${HOME}/.commandcode/skills/deconstruct"
        "${HOME}/.claude/skills/deconstruct"
        "${HOME}/.codex/skills/deconstruct"
        "${HOME}/.config/opencode/skills/deconstruct"
        "${HOME}/.gemini/skills/deconstruct"
        "${HOME}/.freebuff/skills/deconstruct"
      ); shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

SUDO=""
if [[ "$(id -u)" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi

echo "[1/4] Building release binary..."
if [[ "$NO_BUILD" -eq 1 ]]; then
  [[ -f "$ROOT/target/release/deconstruct" ]] || { echo "No prebuilt binary; run without --no-build" >&2; exit 1; }
elif ! (cd "$ROOT" && cargo build --release --quiet); then
  if [[ -f "$ROOT/target/release/deconstruct" ]]; then
    echo "    cargo build failed; using existing target/release/deconstruct"
  else
    echo "    Rust toolchain required: https://rustup.rs" >&2
    exit 1
  fi
fi

echo "[2/4] Installing binary to ${PREFIX}/deconstruct..."
mkdir -p "$PREFIX"
install -m755 "$ROOT/target/release/deconstruct" "$PREFIX/deconstruct"

install_tools() {
  local os pm
  os="$(uname -s)"
  if [[ "$os" == "Darwin" ]]; then pm="brew"
  elif command -v apt-get >/dev/null 2>&1; then pm="apt"
  elif command -v dnf >/dev/null 2>&1; then pm="dnf"
  elif command -v pacman >/dev/null 2>&1; then pm="pacman"
  elif command -v zypper >/dev/null 2>&1; then pm="zypper"
  elif command -v apk >/dev/null 2>&1; then pm="apk"
  elif command -v xbps-install >/dev/null 2>&1; then pm="xbps"
  elif command -v nix-env >/dev/null 2>&1; then pm="nix"
  elif command -v pkg >/dev/null 2>&1 && [[ "$os" == "FreeBSD" ]]; then pm="freebsd-pkg"
  elif command -v pkgin >/dev/null 2>&1; then pm="pkgin"
  elif command -v pkg_add >/dev/null 2>&1; then pm="pkg_add"
  else pm="unknown"; fi

  case "$pm" in
    apt) $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ripgrep upx-ucl zstd p7zip-full binwalk squashfs-tools cpio tshark binutils || true ;;
    dnf) $SUDO dnf install -y -q ripgrep upx zstd p7zip binwalk squashfs-tools cpio wireshark-cli binutils || true ;;
    pacman) $SUDO pacman -Sy --noconfirm --needed ripgrep upx zstd p7zip binwalk squashfs-tools cpio wireshark-cli binutils || true ;;
    zypper) $SUDO zypper --non-interactive install ripgrep upx zstd p7zip binwalk squashfs-tools cpio wireshark binutils || true ;;
    apk) $SUDO apk add --no-cache ripgrep upx zstd p7zip binwalk squashfs-tools cpio tshark binutils || true ;;
    xbps) $SUDO xbps-install -Sy ripgrep upx zstd p7zip binwalk squashfs-tools cpio wireshark binutils || true ;;
    nix) nix-env -iA nixpkgs.ripgrep nixpkgs.upx nixpkgs.zstd nixpkgs.p7zip nixpkgs.binwalk nixpkgs.squashfsTools nixpkgs.cpio || true ;;
    brew) brew install ripgrep upx wabt binwalk p7zip zstd cpio 2>/dev/null || true ;;
    freebsd-pkg) $SUDO pkg install -y ripgrep upx zstd p7zip binwalk squashfs-tools cpio tshark || true ;;
    pkgin) $SUDO pkgin -y install ripgrep upx zstd p7zip binwalk squashfs-tools cpio || true ;;
    pkg_add) $SUDO pkg_add ripgrep upx zstd p7zip binwalk cpio || true ;;
    *) echo "    No supported package manager found; 'deconstruct doctor' lists exact hints for this OS." ;;
  esac

  if command -v python3 >/dev/null 2>&1; then
    PIP_FLAGS=""
    if [[ "$os" == "Linux" ]]; then PIP_FLAGS="--break-system-packages"; fi
    python3 -m pip install $PIP_FLAGS -q lief frida-tools pyelftools capstone unicorn || true
  fi
  if command -v npm >/dev/null 2>&1; then
    npm install -g --silent @electron/asar webcrack prettier || true
  fi
  echo "    Detected package manager: $pm"
}

if [[ "$WITH_TOOLS" -eq 1 ]]; then
  echo "[3/4] Installing optional specialist tools..."
  install_tools
else
  echo "[3/4] Skipping optional tools (pass --with-tools to install them)."
fi

if [[ ${#SKILL_TARGETS[@]} -gt 0 ]]; then
  echo "[4/4] Registering skill in explicitly selected CLIs..."
  for dest in "${SKILL_TARGETS[@]}"; do
    mkdir -p "$dest/modules" "$dest/scripts" "$dest/bin"
    cp "$ROOT/SKILL.md" "$dest/SKILL.md"
    cp "$ROOT/registry.toml" "$ROOT/signatures.toml" "$dest/"
    cp "$ROOT"/modules/*.md "$dest/modules/"
    cp "$ROOT"/scripts/*.py "$dest/scripts/"
    ln -sf "$PREFIX/deconstruct" "$dest/bin/deconstruct"
    echo "    registered: $dest"
  done
else
  echo "[4/4] No CLI skill registration (pass --cc, --claude, --codex, --opencode, --gemini, --freebuff, or --all-skills)."
fi

echo "Done. Run 'deconstruct doctor' to check tool availability."
