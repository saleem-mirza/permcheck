#!/bin/sh
# permcheck PreToolUse hook wrapper (macOS / Linux / Windows-under-git-bash).
#
# Selects the prebuilt permcheck binary for this platform, resolves which rules
# file to use, then runs `permcheck --hook`, passing the PreToolUse event JSON
# (stdin) straight through and its decision JSON straight back out.
#
# hooks.json sources this file in the hook's own shell. It must run in a
# dedicated process because it ends with exec or exit. Direct runs work too.
#
# Fail posture: if no matching binary is bundled, this fails OPEN (prints
# nothing, exits 0) so Claude Code falls back to its normal permission flow — a
# packaging/platform mismatch must never brick every tool call. permcheck is
# defense-in-depth, not the security boundary. The binary itself still fails
# CLOSED (deny) on decision-time errors (bad rules, unparseable input, panic).

set -u

# Plugin root: Claude Code sets CLAUDE_PLUGIN_ROOT; fall back to this script's
# parent dir so the wrapper is also runnable standalone (and in tests). The
# fallback needs a direct run: a sourced script's $0 is the shell, not the file.
root="${CLAUDE_PLUGIN_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"

# Accept both the shell's build target and the OS/CPU pair from uname.
select_binary() {
  case "$1" in
    "Darwin arm64" | "Darwin aarch64" | arm64-apple-darwin* | aarch64-apple-darwin*)
      name=permcheck-darwin-arm64 ;;
    "Darwin x86_64" | "Darwin amd64" | x86_64-apple-darwin*)
      name=permcheck-darwin-x64 ;;
    "Linux aarch64" | "Linux arm64" | aarch64-*-linux-* | arm64-*-linux-*)
      name=permcheck-linux-arm64 ;;
    "Linux x86_64" | "Linux amd64" | x86_64-*-linux-*)
      name=permcheck-linux-x64 ;;
    # Windows on ARM runs the published x64 binary under emulation.
    MINGW* | MSYS* | CYGWIN* | Windows_NT* | *-pc-msys | *-pc-cygwin)
      name=permcheck-windows-x64.exe ;;
    *) return 1 ;;
  esac
}

# Bash records its build target in a read-only array, even when invoked as sh.
# MACHTYPE alone may have been inherited from another shell. Other shells
# and unfamiliar build targets need one probe. Never write to the plugin.
platform=
if [ -n "${BASH_VERSION:-}" ] && command -v shopt >/dev/null 2>&1; then
  # shellcheck disable=SC3054
  platform=${BASH_VERSINFO[5]:-}
fi
if ! select_binary "$platform"; then
  platform=$(uname -sm 2>/dev/null) || exit 0
  select_binary "$platform" || exit 0
fi
bin="$root/bin/$name"

# --- resolve the rules file: env override, then project-local, then bundled ---
if [ -n "${PERMCHECK_RULES:-}" ]; then
  rules="$PERMCHECK_RULES"
elif [ -n "${CLAUDE_PROJECT_DIR:-}" ] && [ -f "$CLAUDE_PROJECT_DIR/.permcheck/rules.json" ]; then
  rules="$CLAUDE_PROJECT_DIR/.permcheck/rules.json"
else
  rules="$root/rules/permcheck.json"
fi

# --- fail open to native permissions if we can't run the engine ---
[ -f "$bin" ] && [ -x "$bin" ] || exit 0

exec "$bin" --hook --rules "$rules"
