#!/usr/bin/env bash
# deconstruct installer — opt-in by design.
# Default: build + install the binary to ~/.local/bin only.
# Nothing else is touched unless you pass explicit flags.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${HOME}/.local/bin"
WITH_TOOLS=0
SKILL_TARGETS=()

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

  (no flags)       Build and install the `deconstruct` binary to ~/.local/bin only
  --prefix DIR     Install binary to DIR instead of ~/.local/bin
  --with-tools     Install optional specialist RE tools (apt/pip/npm)
  --cc             Register skill in Command Code (~/.commandcode/skills/deconstruct)
  --claude         Register skill in Claude Code (~/.claude/skills/deconstruct)
  --codex          Register skill in Codex (~/.codex/skills/deconstruct)
  --opencode       Register skill in OpenCode (~/.config/opencode/skills/deconstruct)
  --gemini         Register skill in Gemini CLI (~/.gemini/skills/deconstruct)
  --freebuff       Register skill in Freebuff (~/.freebuff/skills/deconstruct)
  --all-skills     Explicitly register in every supported CLI
  -h, --help       Show this help

No CLI config is modified unless you explicitly select it with a flag above.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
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

echo "[1/4] Building release binary..."
(cd "$ROOT" && cargo build --release --quiet)

echo "[2/4] Installing binary to ${PREFIX}/deconstruct..."
mkdir -p "$PREFIX"
install -m755 "$ROOT/target/release/deconstruct" "$PREFIX/deconstruct"

if [[ "$WITH_TOOLS" -eq 1 ]]; then
  echo "[3/4] Installing optional specialist tools..."
  OS="$(uname -s)"
  if [[ "$OS" == "Linux" ]]; then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      ripgrep upx-ucl zstd p7zip-full binwalk squashfs-tools cpio tshark binutils || true
    python3 -m pip install --break-system-packages -q lief frida-tools pyelftools capstone || true
    npm install -g --silent @electron/asar webcrack prettier || true
  elif [[ "$OS" == "Darwin" ]]; then
    brew install ripgrep upx wabt binwalk 2>/dev/null || true
    python3 -m pip install -q lief frida-tools pyelftools capstone || true
    npm install -g --silent @electron/asar webcrack prettier || true
  else
    echo "    Automatic tool install is supported on Linux and macOS; run 'deconstruct doctor' for hints."
  fi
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
