"""Check contributed fingerprints and keep their overview up to date.

    uv run python tools/check_fingerprints.py                 # check all of data/community/
    uv run python tools/check_fingerprints.py --write-index   # check, then regenerate the overview
    uv run python tools/check_fingerprints.py export.toml     # check one file before placing it

Contributions live in data/community/<tactic>/<short-name>.toml: one file per
contribution, in the folder of its ATT&CK tactic (the same tactic names as the
files in data/fingerprints/). data/community/README.md has a generated overview
between the index markers; CI fails when it is out of date.

For every entry this re-runs PowerDetect on the entry's `sample` and checks that
the fingerprint it produces is the one in the file, so a reviewer never has to
trust a hash. It also refuses entries that would allow-list anything, that
would fire on the known-good test commands, or that are too broad to share.

Exit code 0 = everything passes, 1 = at least one problem (printed).
"""
from __future__ import annotations

import argparse
import base64
import functools
import re
import sys
import tomllib
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from powerdetect import Rules, analyze  # noqa: E402
from powerdetect.fingerprint import FingerprintDB, toml_files  # noqa: E402

COMMUNITY = ROOT / "data" / "community"
INDEX = COMMUNITY / "README.md"
GENERATED = ROOT / "data" / "fingerprints"
KNOWN_GOOD = [ROOT / "tests" / "data" / "benign.txt", ROOT / "tests" / "data" / "borderline.txt"]
TACTICS = list(Rules().tactics)  # kill-chain order, same names as data/fingerprints/*.toml

REQUIRED = {"type", "value", "label", "verdict", "sample"}
OPTIONAL = {"mitre", "reference", "author", "notes"}
# Contributions may only flag. Allow-listing (LOW) stays in each user's own file.
VERDICTS = {"SUSPICIOUS", "MALICIOUS"}
# structural / payload survive renamed variables, other C2, other obfuscation.
# behavior (just a set of rule IDs) is too broad to share and exact too narrow.
TYPES = {"structural", "payload"}
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_MITRE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
START, END = "<!-- index:start -->", "<!-- index:end -->"


@dataclass
class Contribution:
    tactic: str
    file: str          # path relative to data/community/
    label: str
    verdict: str
    mitre: str
    author: str


@functools.cache
def known_good_fingerprints() -> tuple[dict, ...]:
    return tuple(analyze(c).fingerprints for c in known_good_commands())


def known_good_commands() -> list[str]:
    """The benign and borderline regression corpora (same format as the tests)."""
    out = []
    for path in KNOWN_GOOD:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            if line.startswith("ENC: "):
                b64 = base64.b64encode(line[5:].encode("utf-16-le")).decode()
                line = ("powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                        f"-WindowStyle Hidden -EncodedCommand {b64}")
            out.append(line)
    return out


def _display(f: Path) -> str:
    try:
        return f.resolve().relative_to(COMMUNITY.resolve()).as_posix()
    except ValueError:
        return f.name


def _tactic_of(f: Path) -> tuple[str | None, bool]:
    """(tactic, inside data/community) - the tactic is the file's folder name."""
    try:
        rel = f.resolve().relative_to(COMMUNITY.resolve())
    except ValueError:
        return (f.parent.name if f.parent.name in TACTICS else None), False
    return (rel.parts[0] if len(rel.parts) == 2 and rel.parts[0] in TACTICS else None), True


def check(paths: list[Path], found: list[Contribution] | None = None) -> tuple[list[str], list[str]]:
    """Returns (problems, notes). Valid entries are appended to `found` when given."""
    problems: list[str] = []
    notes: list[str] = []
    files = [f for p in paths for f in toml_files(p)]
    if not files:
        notes.append("no contributed fingerprint files found")
        return problems, notes

    generated = {(e.type, e.value) for e in FingerprintDB(GENERATED).entries} if GENERATED.exists() else set()
    good_fps = known_good_fingerprints()
    seen: dict[tuple[str, str], str] = {}

    for f in files:
        name = _display(f)
        tactic, inside = _tactic_of(f)
        if tactic is None:
            msg = (f"{name}: put it in a tactic folder, data/community/<tactic>/{f.name}, "
                   f"where <tactic> is one of: {', '.join(TACTICS)}")
            (problems if inside else notes).append(msg)
        try:
            cfg = tomllib.loads(f.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as e:
            problems.append(f"{name}: not valid TOML: {e}")
            continue
        extra_top = set(cfg) - {"fingerprint"}
        if extra_top:
            problems.append(f"{name}: unexpected top-level keys {sorted(extra_top)}")
        entries = cfg.get("fingerprint", [])
        if not entries:
            problems.append(f"{name}: no [[fingerprint]] entries")

        for i, e in enumerate(entries, 1):
            where = f"{name} entry {i}"
            before = len(problems)
            missing = REQUIRED - set(e)
            unknown = set(e) - REQUIRED - OPTIONAL
            if missing:
                problems.append(f"{where}: missing {sorted(missing)}")
                continue
            if unknown:
                problems.append(f"{where}: unknown keys {sorted(unknown)} "
                                f"(allowed extras: {sorted(OPTIONAL)})")
            t, v = e["type"], str(e["value"]).lower()
            label, verdict, sample = str(e["label"]).strip(), e["verdict"], str(e["sample"])
            if t not in TYPES:
                problems.append(f"{where}: type {t!r} - use one of {sorted(TYPES)}")
                continue
            if not _HEX16.match(v):
                problems.append(f"{where}: value {v!r} is not a 16-character hex fingerprint")
                continue
            if not label or label.upper().startswith("TODO"):
                problems.append(f"{where}: give it a real label")
            if verdict not in VERDICTS:
                problems.append(f"{where}: verdict {verdict!r} - contributions must be "
                                f"{' or '.join(sorted(VERDICTS))} (keep allow-lists in your own file)")
            for tech in filter(None, (s.strip() for s in str(e.get("mitre", "")).split(","))):
                if not _MITRE.match(tech):
                    problems.append(f"{where}: {tech!r} is not an ATT&CK technique ID like T1059.001")
            ref = e.get("reference")
            if ref is not None and not str(ref).startswith("https://"):
                problems.append(f"{where}: reference must be an https:// link")
            if not sample.strip():
                problems.append(f"{where}: sample is empty")
                continue

            actual = analyze(sample).fingerprints[t]
            if actual != v:
                problems.append(f"{where}: the sample's {t} fingerprint is {actual}, not {v} "
                                f"(did the sample change after export? use {actual})")
            if any(fps[t] == v for fps in good_fps):
                problems.append(f"{where}: matches a known-good command in tests/data - too broad")
            key = (t, v)
            if key in seen:
                problems.append(f"{where}: duplicate of {seen[key]}")
            seen.setdefault(key, where)
            if key in generated:
                notes.append(f"{where}: already in data/fingerprints/ (fine if the label is better)")
            if found is not None and len(problems) == before:
                found.append(Contribution(tactic or "", name, label, verdict,
                                          str(e.get("mitre", "")), str(e.get("author", ""))))
    return problems, notes


# ---------------------------------------------------------------- overview
def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def _tech_link(t: str) -> str:
    return (f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)"
            if _MITRE.match(t) else (t or "-"))


def render_index(items: list[Contribution]) -> str:
    c = Counter(i.verdict for i in items)
    by_tactic: dict[str, list[Contribution]] = defaultdict(list)
    for i in items:
        by_tactic[i.tactic].append(i)
    L = [START, "<!-- generated by: uv run python tools/check_fingerprints.py --write-index -->", "",
         f"**{len(items)} contributed fingerprint{'s' if len(items) != 1 else ''}**: "
         f"{c['MALICIOUS']} MALICIOUS, {c['SUSPICIOUS']} SUSPICIOUS.", "",
         "| Tactic folder | Fingerprints | MALICIOUS | SUSPICIOUS |", "| --- | ---: | ---: | ---: |"]
    for t in TACTICS:
        its = by_tactic.get(t, [])
        tc = Counter(i.verdict for i in its)
        name = f"[{t}](#{t})" if its else t
        L.append(f"| {name} | {len(its)} | {tc['MALICIOUS']} | {tc['SUSPICIOUS']} |")
    for t in TACTICS:
        its = by_tactic.get(t)
        if not its:
            continue
        L += ["", f"### {t}", "", "| Technique | Label | Verdict | File | Author |",
              "| --- | --- | --- | --- | --- |"]
        for i in sorted(its, key=lambda i: (i.mitre or "~", i.label.lower(), i.file)):
            techs = ", ".join(_tech_link(x.strip()) for x in i.mitre.split(",") if x.strip()) or "-"
            L.append(f"| {techs} | {_md(i.label)} | {i.verdict} | [{i.file}]({i.file}) | "
                     f"{_md(i.author) or '-'} |")
    L.append(END)
    return "\n".join(L)


def _current_block(text: str) -> str | None:
    a, b = text.find(START), text.find(END)
    return text[a:b + len(END)] if a >= 0 and b > a else None


def index_is_current(items: list[Contribution]) -> bool:
    return INDEX.exists() and _current_block(INDEX.read_text(encoding="utf-8")) == render_index(items)


def write_index(items: list[Contribution]) -> None:
    text = INDEX.read_text(encoding="utf-8") if INDEX.exists() else "# Community fingerprints\n\n"
    block = _current_block(text)
    new = text.replace(block, render_index(items)) if block else text.rstrip() + "\n\n" + render_index(items) + "\n"
    INDEX.write_text(new, encoding="utf-8")


# ---------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(description="Check contributed fingerprints.")
    p.add_argument("paths", nargs="*", type=Path, help="files or folders (default: data/community)")
    p.add_argument("--write-index", action="store_true", help="regenerate data/community/README.md")
    a = p.parse_args(argv)

    whole = not a.paths
    found: list[Contribution] = []
    problems, notes = check(a.paths or [COMMUNITY], found)
    if whole:
        if a.write_index:
            write_index(found)
            shown = INDEX.relative_to(ROOT) if INDEX.is_relative_to(ROOT) else INDEX
            notes.append(f"overview written to {shown.as_posix()}")
        elif not index_is_current(found):
            problems.append("data/community/README.md is out of date - run: "
                            "uv run python tools/check_fingerprints.py --write-index")
    elif a.write_index:
        notes.append("--write-index only applies when checking the whole data/community folder")
    for n in notes:
        print(f"note: {n}")
    for pr in problems:
        print(f"problem: {pr}")
    print(f"{len(problems)} problem(s)" if problems else f"OK: {len(found)} fingerprint(s) checked")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
