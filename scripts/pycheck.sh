#!/usr/bin/env bash
# Syntax-check every Python module in the backend without needing the deps.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
fail=0
for f in $(find backend/app -name '*.py' | sort); do
  if python3 -m py_compile "$f" 2>/tmp/pyerr.txt; then
    printf '  OK    %s\n' "$f"
  else
    printf '  FAIL  %s\n' "$f"
    sed 's/^/        /' /tmp/pyerr.txt
    fail=1
  fi
done
find backend/app -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null
[ "$fail" -eq 0 ] && echo "ALL_MODULES_COMPILE" || echo "COMPILE_ERRORS_FOUND"
exit "$fail"
