"""Keep the numbers in the docs in step with the data.

    uv run python tools/update_counts.py           # rewrite the counts in place
    uv run python tools/update_counts.py --check   # CI: fail if any count is stale

A count in a Markdown file is written between two invisible tags:

    <!-- count:rules -->129<!-- /count -->

and this script replaces the number with the current value. Available counts:

    rules          rules in powerdetect/rules.toml
    combos         [[combo]] combinations in rules.toml
    obfuscation    scored obfuscation techniques in rules.toml
    fingerprints   generated fingerprints in data/fingerprints/
    community      contributed fingerprints in data/community/
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from powerdetect import Rules  # noqa: E402
from powerdetect.fingerprint import FingerprintDB  # noqa: E402

DOCS = [ROOT / "README.md", ROOT / "CONTRIBUTING.md"]
_TAG = re.compile(r"(<!-- count:(\w+) -->)(.*?)(<!-- /count -->)", re.S)


def counts() -> dict[str, int]:
    rules = Rules()
    out = {"rules": len(rules.rules), "combos": len(rules.combos), "obfuscation": len(rules.obfuscation)}
    for key, folder in (("fingerprints", "fingerprints"), ("community", "community")):
        path = ROOT / "data" / folder
        out[key] = len(FingerprintDB(path).entries) if path.is_dir() else 0
    return out


def update(text: str, values: dict[str, int]) -> tuple[str, list[str]]:
    """Returns (new text, list of 'name: old -> new' changes). Unknown names raise."""
    changes = []

    def rep(m):
        name = m.group(2)
        if name not in values:
            raise KeyError(f"unknown count {name!r} (known: {', '.join(sorted(values))})")
        new = f"{values[name]:,}"
        if m.group(3) != new:
            changes.append(f"{name}: {m.group(3)} -> {new}")
        return f"{m.group(1)}{new}{m.group(4)}"
    return _TAG.sub(rep, text), changes


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Update the counts in the docs.")
    p.add_argument("--check", action="store_true", help="only report stale counts (exit 1 if any)")
    a = p.parse_args(argv)
    values = counts()
    stale = 0
    for doc in DOCS:
        if not doc.exists():
            continue
        text = doc.read_text(encoding="utf-8")
        new, changes = update(text, values)
        for c in changes:
            print(f"{doc.name}: {c}")
        stale += len(changes)
        if changes and not a.check:
            doc.write_text(new, encoding="utf-8")
    if a.check and stale:
        print("counts are out of date - run: uv run python tools/update_counts.py")
        return 1
    print("counts up to date" if not stale else f"updated {stale} count(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
