#!/usr/bin/env python3
"""Repair identifiers that a previous faulty sed pass truncated.

The fault: `sed -i "s/\\r$//"` reached the shell without its backslash and became
`s/r$//`, deleting one trailing letter "r" from every line of every file it ran
on. This script restores the known damaged tokens and reports anything it cannot
fix so a human can look at it.
"""

from __future__ import annotations

import pathlib
import re
import sys

# Exact damaged line -> repaired line. Deliberately explicit: a generic
# "add an r" rule would be a guess, and guessing in a security lab is wrong.
REPAIRS: dict[str, list[tuple[str, str]]] = {
    "backend/app/aws_guard.py": [
        ("    url: st\n", "    url: str\n"),
        ("    host: st\n", "    host: str\n"),
    ],
    "backend/app/cloudtrail.py": [
        ('        event["errorCode"] = erro\n', '        event["errorCode"] = error\n'),
        (
            '        event["errorMessage"] = f"Access denied" if error == "AccessDenied" else erro\n',
            '        event["errorMessage"] = "Access denied" if error == "AccessDenied" else error\n',
        ),
    ],
    "backend/app/lab_state.py": [
        ("from botocore.exceptions import BotoCoreError, ClientErro\n",
         "from botocore.exceptions import BotoCoreError, ClientError\n"),
    ],
    "backend/app/missions/m01_iam_key.py": [
        ("from botocore.exceptions import BotoCoreError, ClientErro\n",
         "from botocore.exceptions import BotoCoreError, ClientError\n"),
    ],
}

# Tokens that only appear when the damage happened. Matched as whole identifiers
# or exact line endings, never as a substring, so "return" does not match "retur".
SUSPECT_PATTERN = r"(?:\bst\b|= erro$|\berro\b|ClientErro\b|\bretur\b|\bimpor\b|\bFals\b|\bTru\b)"


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    changed: list[str] = []

    for relative, pairs in REPAIRS.items():
        path = root / relative
        if not path.exists():
            print(f"  skip   {relative} (missing)")
            continue
        text = path.read_text(encoding="utf-8")
        original = text
        for old, new in pairs:
            if old in text:
                text = text.replace(old, new)
                print(f"  repair {relative}: {old.strip()!r} -> {new.strip()!r}")
            elif new not in text:
                print(f"  WARN   {relative}: neither damaged nor repaired form found for {old.strip()!r}")
        if text != original:
            path.write_text(text, encoding="utf-8")
            changed.append(relative)

    leftovers = []
    pattern = re.compile(SUSPECT_PATTERN)
    for path in sorted((root / "backend/app").rglob("*.py")):
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line):
                leftovers.append(f"{path.relative_to(root)}:{i}: {line.strip()}")

    print()
    if leftovers:
        print("  UNRESOLVED damage:")
        for item in leftovers:
            print(f"    {item}")
        return 1

    print(f"  {len(changed)} file(s) repaired, no unresolved damage")
    return 0


if __name__ == "__main__":
    sys.exit(main())
