#!/usr/bin/env bash
# Strip CRLF line endings from source files WITHOUT using a sed regex.
#
# Why this exists: `sed -i "s/\r$//"` passed through PowerShell loses its
# backslash, becomes `s/r$//`, and silently deletes a trailing letter "r" from
# every line. That corrupts identifiers like `str` -> `st` and `error` -> `erro`.
# `tr -d '\r'` has no such failure mode because the character is never a regex.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

count=0
while IFS= read -r -d '' file; do
  if grep -qU $'\r' "$file" 2>/dev/null; then
    tmp=$(mktemp)
    tr -d '\r' < "$file" > "$tmp"
    cat "$tmp" > "$file"
    rm -f "$tmp"
    printf 'normalised %s\n' "$file"
    count=$((count + 1))
  fi
done < <(find . -type f \
  \( -name '*.py' -o -name '*.ts' -o -name '*.tsx' -o -name '*.sh' \
     -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' -o -name '*.md' \
     -o -name '*.css' -o -name '*.html' -o -name '*.env*' -o -name 'Dockerfile' \) \
  -not -path './node_modules/*' -not -path './.git/*' -print0)

printf '%d file(s) normalised\n' "$count"
