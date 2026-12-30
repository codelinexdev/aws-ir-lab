#!/usr/bin/env bash
# Print every line that contains a known-bad truncated token.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
python3 - <<'PY'
import pathlib
import re

bad = re.compile(r"\b(st|erro|retur|whil|impor|Excep|Fals|Tru)\b")
found = False
for path in sorted(pathlib.Path("backend/app").rglob("*.py")):
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if bad.search(line):
            print(f"{path}:{i}: {line}")
            found = True
print("none found" if not found else "")
PY
