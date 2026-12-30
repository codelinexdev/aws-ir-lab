#!/usr/bin/env bash
# Repair the two known line-truncation artefacts and verify nothing else is cut.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

python3 - <<'PY'
import pathlib, re

targets = {
    "backend/app/lab_state.py": ("from botocore.exceptions import", "from botocore.exceptions import BotoCoreError, ClientError"),
    "backend/app/missions/m01_iam_key.py": ("from botocore.exceptions import", "from botocore.exceptions import BotoCoreError, ClientError"),
}

for path, (prefix, replacement) in targets.items():
    p = pathlib.Path(path)
    lines = p.read_text(encoding="utf-8").splitlines()
    changed = False
    for i, line in enumerate(lines):
        if line.startswith(prefix) and line != replacement:
            print(f"fix  {path}:{i+1}  {line!r} -> {replacement!r}")
            lines[i] = replacement
            changed = True
    if changed:
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")

# Look for other suspiciously short/odd import lines.
for p in pathlib.Path("backend/app").rglob("*.py"):
    for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if s.startswith(("from ", "import ")) and (s.endswith(",") or s.endswith("(")):
            print(f"SUSPECT {p}:{i}  {s!r}")
print("repair pass complete")
PY
