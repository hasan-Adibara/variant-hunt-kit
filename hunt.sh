#!/usr/bin/env bash
# variant-hunt sweep: run the annotated pattern files against a source tree
# and print a candidate report. Read-only. Linux/macOS (git-bash ok).
#
#   ./hunt.sh /path/to/source/tree [component-name]
#
# Requires ripgrep (rg). Output: candidates.txt with file:line + pattern class.

set -u
TREE="${1:?usage: hunt.sh <source-tree> [component-name]}"
COMP="${2:-unnamed}"
KIT="$(cd "$(dirname "$0")" && pwd)"
OUT="candidates-${COMP}-$(date +%Y%m%d-%H%M).txt"

[[ -d "$TREE" ]] || { echo "no such tree: $TREE"; exit 1; }
command -v rg >/dev/null || { echo "ripgrep required: https://github.com/BurntSushi/ripgrep"; exit 1; }

echo "== variant hunt sweep: $TREE (component: $COMP) =="

sweep() { # $1=pattern file $2=label
  # strip comment (#) and blank lines from the pattern file, use PCRE2
  local tmp="$(mktemp)"
  grep -v -e '^\s*#' -e '^\s*$' "$KIT/$1" > "$tmp"
  rg -n --no-heading --pcre2 -S -f "$tmp" "$TREE" 2>/dev/null \
    | sed "s|^|[$2] |"
  rm -f "$tmp"
}

{
  echo "# candidate report -- $COMP -- $(date -u +%FT%TZ)"
  echo "# tree: $TREE"
  echo
  echo "--- kernel patterns ---"
  sweep patterns-kernel-c.txt "K"
  echo
  echo "--- userspace daemon patterns ---"
  sweep patterns-c-daemons.txt "D"
} | tee "$OUT"

echo
echo "report: $OUT"
echo "next: every hit goes through triage-checklist.md (7 questions)."
echo "      hits are candidates, not findings."
