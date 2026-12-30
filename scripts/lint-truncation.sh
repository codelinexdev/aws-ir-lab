#!/usr/bin/env bash
# Find truncated identifiers: a line that ends mid-word, detected by asking
# Python to compile the module and by scanning for names used but never defined.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

python3 - <<'PY'
import ast
import pathlib
import sys

problems = []

for path in sorted(pathlib.Path("backend/app").rglob("*.py")):
    src = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        problems.append(f"{path}:{exc.lineno}: SYNTAX {exc.msg}")
        continue

    # Every name that is loaded somewhere in the module.
    loaded = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    # Every name that is bound somewhere in the module.
    bound = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, ast.Global):
            bound.update(node.names)

    builtins = set(dir(__builtins__)) if not isinstance(__builtins__, dict) else set(__builtins__)
    unknown = sorted(loaded - bound - builtins - {"self", "cls"})
    if unknown:
        problems.append(f"{path}: possibly undefined names: {', '.join(unknown)}")

    # Heuristic: a line ending in an identifier that is a strict prefix of
    # another identifier used elsewhere in the same file suggests truncation.
    all_ids = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    for name in all_ids:
        longer = [o for o in all_ids if o != name and o.startswith(name) and len(o) == len(name) + 1]
        if longer:
            problems.append(
                f"{path}: '{name}' looks truncated, a longer name '{longer[0]}' also exists"
            )

if problems:
    for p in problems:
        print("  PROBLEM", p)
    sys.exit(1)
print("no truncated identifiers or undefined names found")
PY
