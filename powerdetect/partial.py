"""Safe partial evaluation: resolve values that obfuscated scripts build at run time.

Nothing here executes anything. Each function reads the script as text, works
out values that are fully determined by literals in the script (or by fixed
Windows constants), and writes them back as literals so the ordinary rewrites
in deobfuscate.py can fold them further. Anything that depends on input,
loops, functions or the environment of a particular machine is left alone.

  propagate_variables - $a='Ne'; $a+='t.WebClient'; New-Object $a
                        -> New-Object 'Net.WebClient'
  resolve_slicing     - $env:ComSpec[4,15,25] -> 'I','e','x'
                        $ShellId[1]+$ShellId[13]+'x', (gv '*mdr*').Name[3,11,2],
                        'literal'[2,0,1] and ranges such as [5..9]
  resolve_join_infix  - ('I','e','x') -join '' -> 'Iex'
  xor_layers          - payloads XOR-ed with a fixed key (-bxor 0x35, or a
                        repeating string key) inside base64, byte arrays or strings
"""
from __future__ import annotations

import base64
import re

MAX_TEXT = 2_000_000          # skip partial evaluation for larger texts
MAX_INLINE = 256              # a value used more than 3 times is only inlined up to this size

_SQ = r"'(?:[^']|'')*'"
_DQ = r'"(?:[^"`$]|`.)*"'
_LIT = rf"(?:{_SQ}|{_DQ})"
_NUM = r"(?:0x[0-9a-fA-F]+|\d+)"
_LIT_RE = re.compile(_LIT)
_NUM_RE = re.compile(_NUM)


def _unquote(lit: str) -> str:
    if lit.startswith("'"):
        return lit[1:-1].replace("''", "'")
    return lit[1:-1]


def _quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


# ---------------------------------------------------------------- context scanner
# kind per character: c = code, s = single-quoted string, d = double-quoted string,
# x = comment. depth = nesting of (), {}, [] in code (subexpressions inside "..." count
# too); block = nesting of {} only (script blocks: loops, functions, if/else bodies).
def _scan(s: str) -> tuple[list[str], list[int], list[int]]:
    n = len(s)
    kind = ["c"] * n
    depth = [0] * n
    block = [0] * n
    stack: list[str] = []        # open brackets; "$(" / "@$(" mark a subexpression in a string
    mode = "c"                   # c | s | d | hs | hd | x | bx
    i = 0
    d = 0
    b = 0
    while i < n:
        ch = s[i]
        block[i] = b
        if mode == "c":
            if s.startswith("<#", i):
                mode = "bx"
                kind[i] = kind[i + 1] = "x"; depth[i] = depth[i + 1] = d
                i += 2; continue
            if ch == "#":
                mode = "x"
            elif s.startswith("@'", i) and (i + 2 >= n or s[i + 2] in "\r\n"):
                mode = "hs"
            elif s.startswith('@"', i) and (i + 2 >= n or s[i + 2] in "\r\n"):
                mode = "hd"
            elif ch == "'":
                mode = "s"
            elif ch == '"':
                mode = "d"
            elif ch in "({[":
                stack.append(ch); d += 1
                if ch == "{":
                    b += 1
            elif ch in ")}]":
                if stack:
                    top = stack.pop(); d = max(0, d - 1)
                    if top == "{":
                        b = max(0, b - 1)
                    if top in ("$(", "@$("):
                        kind[i] = "c"; depth[i] = d
                        mode = "d" if top == "$(" else "hd"
                        i += 1; continue
            kind[i] = "x" if mode == "x" else ("c" if mode == "c" else mode[-1])
            depth[i] = d
            i += 1
            continue
        if mode == "x":
            kind[i] = "x"; depth[i] = d
            if ch in "\r\n":
                mode = "c"; kind[i] = "c"
            i += 1; continue
        if mode == "bx":
            kind[i] = "x"; depth[i] = d
            if s.startswith("#>", i):
                kind[i + 1] = "x"; depth[i + 1] = d
                mode = "c"; i += 2; continue
            i += 1; continue
        if mode == "s":
            kind[i] = "s"; depth[i] = d
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    kind[i + 1] = "s"; depth[i + 1] = d; i += 2; continue
                mode = "c"
            i += 1; continue
        if mode == "hs":
            kind[i] = "s"; depth[i] = d
            if ch in "\r\n" and s.startswith("'@", i + 1 + (ch == "\r" and i + 1 < n and s[i + 1] == "\n")):
                j = i + 1 + (ch == "\r" and i + 1 < n and s[i + 1] == "\n")
                for k in range(i, j + 2):
                    kind[k] = "s"; depth[k] = d
                mode = "c"; i = j + 2; continue
            i += 1; continue
        # double-quoted ("d") and double-quoted here-string ("hd")
        kind[i] = "d"; depth[i] = d
        if ch == "`" and i + 1 < n:
            kind[i + 1] = "d"; depth[i + 1] = d; i += 2; continue
        if s.startswith("$(", i):
            kind[i + 1] = "c"
            stack.append("$(" if mode == "d" else "@$("); d += 1
            mode = "c"; i += 2; continue
        if mode == "d" and ch == '"':
            if i + 1 < n and s[i + 1] == '"':
                kind[i + 1] = "d"; depth[i + 1] = d; i += 2; continue
            mode = "c"
        elif mode == "hd" and ch in "\r\n":
            j = i + 1 + (ch == "\r" and i + 1 < n and s[i + 1] == "\n")
            if s.startswith('"@', j):
                for k in range(i, j + 2):
                    kind[k] = "d"; depth[k] = d
                mode = "c"; i = j + 2; continue
        i += 1
    return kind, depth, block


# ---------------------------------------------------------------- variable propagation
_VAR = re.compile(r"\$(?:\{(\w+)\}|(\w+))(?![\w:])")
_ASSIGN_AFTER = re.compile(r"\s*(\+)?=(?![=])")
_SKIP = {"_", "args", "input", "this", "psitem", "true", "false", "null", "matches",
         "lastexitcode", "error", "foreach", "switch", "psboundparameters", "myinvocation",
         "executioncontext", "host", "home", "pshome", "shellid", "pid", "pwd", "profile",
         "psscriptroot", "pscommandpath", "stacktrace", "event", "sender", "eventargs"}
# Anything that changes a variable in a way we don't model makes it unsafe everywhere.
_UNSAFE_PATTERNS = [
    re.compile(r"\$(?:\{(\w+)\}|(\w+))\s*(?:\+\+|--)"),
    re.compile(r"(?:\+\+|--)\s*\$(?:\{(\w+)\}|(\w+))"),
    re.compile(r"(?i)\bforeach\s*\(\s*\$(?:\{(\w+)\}|(\w+))"),
    re.compile(r"(?i)\[ref\]\s*\$(?:\{(\w+)\}|(\w+))"),
    re.compile(r"\$(?:\{(\w+)\}|(\w+))\s*(?:\[[^\]]*\]|\.\w+)\s*(?:\+|-|\*|/)?=(?!=)"),
    re.compile(r"(?i)-(?:outvariable|ov|errorvariable|ev|pipelinevariable|pv|warningvariable|wv|"
               r"informationvariable|iv)\s*:?\s*['\"]?\+?(\w+)()"),
    re.compile(r"\$(?:\{(\w+)\}|(\w+))\s*(?:-|\*|/|%)=(?!=)"),
]
# Set-Variable / New-Variable with a literal value, outside any block
_SETVAR = re.compile(
    rf"(?i)\b(?:set-variable|new-variable|sv|nv|set)\s+(?:-name\s+)?['\"]?(\w+)['\"]?\s+(?:-value\s+)?({_LIT}|{_NUM})(?=\s*(?:;|\r|\n|$))")
# (gv x).Value / (Get-Variable x -ValueOnly) / (gi variable:x).Value / ${variable:x}
_GETVAR = re.compile(
    r"(?i)\(\s*(?:get-variable|gv)\s+(?:-name\s+)?['\"]?(\w+)['\"]?\s+-va\w*\s*\)"
    r"|\(\s*(?:get-variable|gv)\s+(?:-name\s+)?['\"]?(\w+)['\"]?\s*\)\s*\.\s*value\b"
    r"|\(\s*(?:get-item|gi|get-childitem|ls|dir|gci)\s+['\"]?variable:\\?(\w+)['\"]?\s*\)\s*\.\s*value\b"
    r"|\$\{variable:(\w+)\}")


_VARCMD = re.compile(r"(?i)\b(?:sv|gv|nv|set|\w+-variable|variable:)")


def _name(m: re.Match) -> str:
    return next(g for g in m.groups() if g is not None).lower()


def _stmt_end(s: str, start: int, kind: list[str], depth: list[int]) -> int:
    """End of the statement that starts at `start` (exclusive): next ; or newline
    at the same depth, or the bracket that closes the enclosing block."""
    base = depth[start] if start < len(s) else 0
    i = start
    while i < len(s):
        if kind[i] == "c":
            ch = s[i]
            if depth[i] < base or (ch in ")}]" and depth[i] <= base):
                return i
            if depth[i] == base and ch in ";\r\n":
                return i
            if depth[i] == base and ch == "|":
                return i
        i += 1
    return i


def _literal_value(rhs: str) -> tuple[str, str] | None:
    """('s', text) for a string literal, ('n', text) for a number, else None."""
    rhs = rhs.strip()
    m = re.fullmatch(rf"(?:\[string\]\s*)?({_LIT})", rhs, re.I)
    if m:
        lit = m.group(1)
        if lit.startswith('"') and "`" in lit:
            return None  # escape sequences: don't guess
        return "s", _unquote(lit)
    if re.fullmatch(rf"(?:\[(?:int|byte|int32|long)\]\s*)?{_NUM}", rhs, re.I):
        return "n", rhs.split("]")[-1].strip()
    return None


def propagate_variables(s: str, r) -> str:
    if len(s) > MAX_TEXT or ("$" not in s and not _VARCMD.search(s)):
        return s
    kind, depth, block = _scan(s)

    unsafe: set[str] = set()
    for pat in _UNSAFE_PATTERNS:
        for m in pat.finditer(s):
            if kind[m.start()] == "c":
                unsafe.add(_name(m))

    # (order, start, end, name, op, value); an assignment takes effect at the end of its
    # statement, so `$a = $a + 'x'` reads the old value of $a on the right-hand side
    events = []
    for m in _VAR.finditer(s):
        p = m.start()
        if kind[p] not in "cd":
            continue
        name = _name(m)
        if name in _SKIP:
            continue
        a = _ASSIGN_AFTER.match(s, m.end()) if kind[p] == "c" else None
        if a:
            end = _stmt_end(s, a.end(), kind, depth)
            if depth[p] > 0:  # inside a block, a loop header or a condition
                unsafe.add(name)
            events.append((end, p, m.end(), name, "assign+" if a.group(1) else "assign",
                           _literal_value(s[a.end():end])))
        else:
            events.append((p, p, m.end(), name, "use", None))
    for m in _SETVAR.finditer(s):
        if kind[m.start()] != "c":
            continue
        name = m.group(1).lower()
        if depth[m.start()] > 0:
            unsafe.add(name)
            continue
        events.append((m.end(), m.start(), m.start(), name, "assign", _literal_value(m.group(2))))
    for m in _GETVAR.finditer(s):
        if kind[m.start()] != "c":
            continue
        events.append((m.start(), m.start(), m.end(), _name(m), "getvar", None))

    events.sort(key=lambda e: (e[0], e[1]))
    uses: dict[str, int] = {}
    assigns: dict[str, int] = {}
    for e in events:
        bucket = assigns if e[4].startswith("assign") else uses
        bucket[e[3]] = bucket.get(e[3], 0) + 1

    known: dict[str, tuple[str, str] | None] = {}
    reps: list[tuple[int, int, str]] = []
    for _order, pos, end, name, op, val in events:
        if op == "assign":
            known[name] = val
            continue
        if op == "assign+":
            cur = known.get(name)
            known[name] = (("s", cur[1] + val[1]) if cur and val and cur[0] == "s" == val[0] else None)
            continue
        if name in unsafe:
            continue
        v = known.get(name)
        if v is None:
            continue
        # inside a script block, only trust a variable that is assigned exactly once
        if block[pos] > 0 and assigns.get(name, 0) != 1:
            continue
        if uses.get(name, 0) > 3 and len(v[1]) > MAX_INLINE:
            continue
        if kind[pos] == "d":
            if op != "use":
                continue
            raw = v[1] if v[0] == "s" else str(int(v[1], 0))
            rep = raw.replace("`", "``").replace('"', '`"').replace("$", "`$")
        else:
            rep = _quote(v[1]) if v[0] == "s" else v[1]
            if op == "use" and end < len(s) and s[end] in ".[" and v[0] == "n":
                rep = f"({rep})"
        reps.append((pos, end, rep))
    if not reps:
        return s
    reps.sort()
    out, last = [], 0
    for pos, end, rep in reps:
        if pos < last:
            continue  # overlaps a span already replaced (e.g. ${variable:x} inside (gv ...))
        out.append(s[last:pos]); out.append(rep)
        last = end
    out.append(s[last:])
    r.hit("variable-propagation", len(reps))
    return "".join(out)


# ---------------------------------------------------------------- slicing known values
# Values that are the same on every standard Windows installation. Obfuscators slice
# single characters out of them ($env:ComSpec[4,15,25] = 'Iex') to avoid writing keywords.
KNOWN_VALUES = {
    "env:comspec": r"C:\WINDOWS\system32\cmd.exe",
    "env:windir": r"C:\WINDOWS",
    "env:systemroot": r"C:\WINDOWS",
    "env:public": r"C:\Users\Public",
    "env:programdata": r"C:\ProgramData",
    "env:allusersprofile": r"C:\ProgramData",
    "env:programfiles": r"C:\Program Files",
    "env:commonprogramfiles": r"C:\Program Files\Common Files",
    "env:systemdrive": "C:",
    "env:os": "Windows_NT",
    "env:psmodulepath": None,  # differs per machine: never resolved
    "pshome": r"C:\Windows\System32\WindowsPowerShell\v1.0",
    "shellid": "Microsoft.PowerShell",
    "verbosepreference": "SilentlyContinue",
    "debugpreference": "SilentlyContinue",
    "erroractionpreference": "Continue",
    "warningpreference": "Continue",
    "progresspreference": "Continue",
    "informationpreference": "SilentlyContinue",
    "confirmpreference": "High",
}
# Automatic variable names, for (Get-Variable '*mdr*').Name style lookups.
AUTOMATIC_NAMES = [
    "MaximumDriveCount", "MaximumFunctionCount", "MaximumAliasCount", "MaximumVariableCount",
    "MaximumErrorCount", "MaximumHistoryCount", "ConfirmPreference", "DebugPreference",
    "ErrorActionPreference", "ErrorView", "FormatEnumerationLimit", "InformationPreference",
    "LogCommandHealthEvent", "LogCommandLifecycleEvent", "LogEngineHealthEvent",
    "LogEngineLifecycleEvent", "LogProviderHealthEvent", "LogProviderLifecycleEvent",
    "NestedPromptLevel", "OutputEncoding", "ProgressPreference", "PSEmailServer",
    "PSSessionApplicationName", "PSSessionConfigurationName", "PSSessionOption",
    "VerbosePreference", "WarningPreference", "WhatIfPreference", "PSCulture", "PSUICulture",
    "PSVersionTable", "PSHOME", "ShellId", "PSEdition", "ExecutionContext", "Host", "HOME",
    "PID", "PWD", "StackTrace", "Error", "true", "false", "null",
]

_IDX = r"\[\s*((?:-?\d+\s*(?:\.\.\s*-?\d+)?\s*,\s*)*-?\d+\s*(?:\.\.\s*-?\d+)?)\s*\]"
_KNOWN_REF = (r"(?:\$\{?(env:\w+|pshome|shellid|\w+preference)\}?"
              r"|\(\s*\[string\]\s*\$(\w+preference)\s*\)"
              r"|\$(\w+preference)\s*\.\s*tostring\s*\(\s*\))")
_SLICE_KNOWN = re.compile(_KNOWN_REF + _IDX, re.I)   # no space: '$x [0]' is not indexing
_SLICE_LIT = re.compile(rf"({_LIT}){_IDX}")
_GV_NAME = re.compile(
    r"\(\s*(?:get-variable|gv|get-childitem\s+variable:|ls\s+variable:|dir\s+variable:|gci\s+variable:)\s*"
    r"(?:-name\s+)?(['\"]?)([\w*?]+)\1\s*\)\s*\.\s*name\b", re.I)


def _indices(spec: str) -> list[int]:
    out = []
    for part in re.split(r"\s*,\s*", spec.strip()):
        if ".." in part:
            a, b = (int(x) for x in part.split(".."))
            step = 1 if b >= a else -1
            out.extend(range(a, b + step, step))
        else:
            out.append(int(part))
    return out


def _slice(value: str, spec: str) -> str | None:
    try:
        chars = [value[i] for i in _indices(spec)]
    except (IndexError, ValueError):
        return None
    if len(chars) > 4096:
        return None
    if len(chars) == 1:
        return _quote(chars[0])
    return "(" + ",".join(_quote(c) for c in chars) + ")"


def resolve_slicing(s: str, r) -> str:
    def known(m):
        key = next(g for g in m.groups()[:3] if g).lower()
        value = KNOWN_VALUES.get(key)
        # if the script sets the variable itself, the standard value doesn't apply
        if not value or re.search(rf"(?i)\$\{{?{re.escape(key)}\}}?\s*\+?=(?!=)", s):
            return m.group(0)
        rep = _slice(value, m.group(4))
        if rep is None:
            return m.group(0)
        r.hit("value-slicing")
        return rep

    def lit(m):
        rep = _slice(_unquote(m.group(1)), m.group(2))
        if rep is None:
            return m.group(0)
        r.hit("value-slicing")
        return rep

    def gvname(m):
        pat = "^" + re.escape(m.group(2)).replace(r"\*", ".*").replace(r"\?", ".") + "$"
        hits = [n for n in AUTOMATIC_NAMES if re.match(pat, n, re.I)]
        if len(hits) != 1:
            return m.group(0)
        r.hit("value-slicing")
        return _quote(hits[0])

    s = _GV_NAME.sub(gvname, s)
    s = _SLICE_KNOWN.sub(known, s)
    return _SLICE_LIT.sub(lit, s)


# ('I','e','x') -join ''   ->  'Iex'
# (Unary `-join 'a','b'` only joins 'a' in PowerShell, so it is deliberately not handled.)
_JOIN_INFIX = re.compile(rf"\(\s*((?:{_LIT})(?:\s*,\s*{_LIT})+)\s*\)\s*-join\s*({_LIT})", re.I)
# ('i','e')+'x'  ->  ('i','e','x')   (adding to an array appends)
_ARRAY_APPEND = re.compile(rf"\(\s*((?:{_LIT})(?:\s*,\s*{_LIT})+)\s*\)\s*\+\s*({_LIT})")


def resolve_join_infix(s: str, r) -> str:
    def rep(m):
        r.hit("string-concatenation")
        return _quote(_unquote(m.group(2)).join(_unquote(a) for a in _LIT_RE.findall(m.group(1))))
    s = _ARRAY_APPEND.sub(lambda m: f"({m.group(1)},{m.group(2)})", s)
    return _JOIN_INFIX.sub(rep, s)


# ---------------------------------------------------------------- XOR-encoded payloads
_XOR_NUM = re.compile(rf"-bxor\s*\(?\s*(?:\[(?:byte|int|char)\]\s*)?({_NUM})\b", re.I)
_XOR_STRKEY = re.compile(rf"-bxor\s*\(?\s*(?:\[(?:byte|int|char)\]\s*)?({_LIT})\s*\[", re.I)
_B64_ARG = re.compile(rf"FromBase64String\s*\(\s*({_LIT})\s*\)", re.I)
_BYTE_LIST = re.compile(r"(?<![\w.])((?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){7,}(?:0x[0-9a-fA-F]{1,2}|\d{1,3}))(?![\w.])")
MAX_XOR_DATA = 1_000_000


def _looks_like_text(t: str) -> bool:
    if len(t.strip()) < 8:
        return False
    ok = sum(1 for c in t if c.isprintable() or c in "\r\n\t") / len(t)
    if ok < 0.95:
        return False
    return sum(1 for c in t if c.isalpha()) / len(t) > 0.4


# Words that show up in decoded PowerShell / command lines. A XOR result only counts as
# a payload if it reads as code: XOR with 0x20 flips letter case, which is printable but
# meaningless, so printable alone is not enough.
_CODE_WORDS = ("new-object", "invoke", "http", "iex", "system.", "function", "param",
               "get-", "set-", "start-", "::", "write-", "convert", "base64", "download",
               "webclient", "-join", "$env:", "powershell", "add-type", "reflection",
               "assembly", "cmd", ".exe", "hidden", "-nop", "out-", "$", "(", ")", " ")


def _code_score(t: str) -> int:
    low = t.lower()
    return sum(1 for w in _CODE_WORDS if w in low)


def _decode_bytes(data: bytes) -> str | None:
    cands = []
    if len(data) > 1 and data[1::2].count(0) > len(data) // 4:
        cands.append(data.decode("utf-16-le", errors="replace"))
    cands.append(data.decode("utf-8", errors="replace"))
    for t in cands:
        if _looks_like_text(t):
            return t
    return None


def xor_layers(text: str, r) -> list[tuple[str, str]]:
    """Payloads decoded by XOR with a key written in the script. Returns (source, text)."""
    if "bxor" not in text.lower() or len(text) > MAX_TEXT:
        return []
    keys: list[tuple[str, bytes]] = []
    for m in _XOR_NUM.finditer(text):
        k = int(m.group(1), 0)
        if 0 < k < 256 and not any(kb == bytes([k]) for _, kb in keys):
            keys.append((f"0x{k:02x}", bytes([k])))
    for m in _XOR_STRKEY.finditer(text):
        kb = _unquote(m.group(1)).encode("utf-8")
        if 0 < len(kb) <= 256 and not any(x == kb for _, x in keys):
            keys.append((repr(_unquote(m.group(1))), kb))
    if not keys:
        return []

    datas: list[bytes] = []
    for m in _B64_ARG.finditer(text):
        blob = re.sub(r"\s", "", _unquote(m.group(1)))
        try:
            datas.append(base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True))
        except Exception:  # noqa: BLE001
            pass
    for m in _BYTE_LIST.finditer(text):
        nums = [int(x, 0) for x in re.split(r"\s*,\s*", m.group(1))]
        if all(0 <= x < 256 for x in nums):
            datas.append(bytes(nums))
    for m in _LIT_RE.finditer(text):
        v = _unquote(m.group(0))
        if len(v) >= 12 and all(ord(c) < 256 for c in v):
            datas.append(v.encode("latin-1"))

    out, seen = [], set()
    for data in datas[:64]:
        if not data or len(data) > MAX_XOR_DATA:
            continue
        before = _code_score(data.decode("latin-1"))
        for label, key in keys[:8]:
            x = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
            t = _decode_bytes(x)
            if t and t not in seen and _code_score(t) >= 4 and _code_score(t) > before:
                seen.add(t)
                r.hit("xor-encoding")
                out.append((f"XOR key {label}", t))
                break
    return out
