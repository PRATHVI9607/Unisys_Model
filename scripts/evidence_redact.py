"""Redact secret values from captured evidence before it is saved (kubectl/helm output, env dumps, logs).

    kubectl --context k3d-kubeheal -n kubeheal get secret x -o yaml | python scripts/evidence_redact.py > out.yaml
    python scripts/evidence_redact.py capture --out docs/.../manifest.yaml -- helm get manifest kubeheal -n kubeheal
    python scripts/evidence_redact.py --in-place FILE [FILE ...]
    python scripts/evidence_redact.py --check PATH [PATH ...]     exit 1 if anything would be redacted or a
                                                                  high-entropy key-like token remains

What is replaced with `<redacted>` (the rest of each line and file is kept):
  * every value under `data:` / `stringData:` of a Kubernetes Secret (YAML block or flow style, single objects,
    `kind: List` items, JSON objects, and the JSON inside `last-applied-configuration` annotations);
  * values of keys or env vars with a secret-like name (password, token, secret, api key, private key, HMAC key,
    client secret, ...; not names such as `secretName`, `existingSecret`, `passwordKey`);
  * `Bearer <token>`, credentials in URLs (`scheme://user:pass@host`), kubeconfig `client-key-data` / `token`,
    and the body of PEM private keys.
Placeholders are left alone: `<...>`, `$(VAR)`, `${VAR}`, `{{ ... }}`, `""`, booleans and numbers.

`--check` and the importable `findings()` report `line` and `kind` only; secret values are never printed.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

REDACTED = "<redacted>"
_MIN_LITERAL = 6          # shorter values found structurally are replaced in place only, never text-wide

# ------------------------------------------------------------------ names and placeholders
_SENS_EXACT = {
    "password", "passwd", "pass", "pwd", "token", "secret", "apikey", "accesskey", "secretkey", "privatekey",
    "hmackey", "clientsecret", "requirepass", "masterauth", "authtoken", "bearertoken", "idtoken",
    "refreshtoken", "accesstoken", "clientkeydata", "secretaccesskey", "sessiontoken",
}
_SENS_SUFFIX = ("password", "passwd", "token", "secret", "apikey", "privatekey", "hmackey", "accesskey",
                "secretkey", "clientsecret", "keydata")
_NOT_PREFIX = ("existing", "use", "enable", "create", "mount", "auto", "skip", "rotate", "has", "is", "require")
_NOT_SUFFIX = ("name", "names", "ref", "refs", "file", "path", "mode", "type", "enabled", "header", "ttl",
               "seconds", "length", "count", "id", "ids", "selector", "env", "source", "status", "reason")


def sensitive_name(name: str) -> bool:
    """True for a key or env var name whose value is a credential (not for names of Secrets or key references)."""
    n = re.sub(r"[^a-z0-9]", "", name.lower())
    if not n or n.startswith(_NOT_PREFIX) or n.endswith(_NOT_SUFFIX):
        return False
    return n in _SENS_EXACT or n.endswith(_SENS_SUFFIX)


_PLACEHOLDER = re.compile(
    r"""^(?:["']?(?:<[^<>]*>|\$\([^)]*\)|\$\{[^}]*\}|\{\{.*\}\}|\*+|redacted|REDACTED|true|false|null|~|[-+]?\d+(?:\.\d+)?)?["']?)$""")


_RESOURCE_REF = re.compile(r"""^["']?(?:secrets?|configmaps?)/[a-z0-9][a-z0-9.-]*["']?$""")   # `kubectl get -o name`


def is_placeholder(value: str) -> bool:
    v = value.strip()
    return v in ("", '""', "''") or bool(_PLACEHOLDER.match(v)) or bool(_RESOURCE_REF.match(v))


def _quoted(old: str) -> str:
    old = old.strip()
    return f"'{REDACTED}'" if old.startswith("'") else f'"{REDACTED}"'


# ------------------------------------------------------------------ YAML Secret blocks (line based, tolerant)
_KIND_SECRET = re.compile(r"""^(\s*)(-\s+)?kind:\s*["']?Secret["']?\s*(?:#.*)?$""")
_DOC_SEP = re.compile(r"^(---|\.\.\.)\s*(#.*)?$")


def _shape(line: str) -> Tuple[int, bool, int, str]:
    """(leading spaces, starts a list item, indent of the first key, text after the indent/dash)."""
    lead = len(line) - len(line.lstrip(" "))
    rest = line[lead:]
    m = re.match(r"-(\s+)", rest)
    if m:
        return lead, True, lead + 1 + len(m.group(1)), rest[m.end():]
    return lead, False, lead, rest


def _skip(line: str) -> bool:
    s = line.strip()
    return not s or s.startswith("#")


def _secret_spans(lines: List[str]) -> List[Tuple[int, int, int]]:
    """(start, end, key indent) of every YAML mapping that has `kind: Secret` at its own level."""
    spans = []
    for k, line in enumerate(lines):
        m = _KIND_SECRET.match(line)
        if not m:
            continue
        key_indent = len(m.group(1)) + len(m.group(2) or "")
        start = k
        for i in range(k, -1, -1):
            if _DOC_SEP.match(lines[i]):
                start = i + 1
                break
            if i != k and _skip(lines[i]):
                continue
            lead, dash, kind_at, _ = _shape(lines[i])
            if dash and kind_at == key_indent:
                start = i
                break
            if (not dash and lead < key_indent) or (dash and kind_at < key_indent):
                start = i + 1
                break
            start = i
        end = len(lines)
        for j in range(k + 1, len(lines)):
            if _DOC_SEP.match(lines[j]):
                end = j
                break
            if _skip(lines[j]):
                continue
            lead, dash, kind_at, _ = _shape(lines[j])
            if lead < key_indent or (dash and kind_at == key_indent):
                end = j
                break
        spans.append((start, end, key_indent))
    return spans


def _redact_flow_map(text: str) -> str:
    return re.sub(r"""([{,]\s*[^:{},]+:\s*)("[^"]*"|'[^']*'|[^,}]+)""",
                  lambda m: m.group(1) + (m.group(2) if is_placeholder(m.group(2)) else _quoted(m.group(2))), text)


def _redact_yaml_secrets(lines: List[str], hits: List[Tuple[int, str]]) -> List[Optional[str]]:
    out: List[Optional[str]] = list(lines)
    for start, end, key_indent in _secret_spans(lines):
        i = start
        while i < end:
            _, _, at, rest = _shape(lines[i])
            m = re.match(r"(data|stringData):\s*(.*?)\s*$", rest) if at == key_indent else None
            if not m:
                i += 1
                continue
            inline = m.group(2)
            if inline.startswith("{"):
                new = lines[i][: len(lines[i]) - len(rest)] + f"{m.group(1)}: " + _redact_flow_map(inline)
                if new != lines[i]:
                    out[i] = new
                    hits.append((i + 1, "secret-data"))
                i += 1
                continue
            j = i + 1
            entry_indent = None
            in_block = False
            while j < end:
                line = lines[j]
                if _skip(line) and not in_block:
                    j += 1
                    continue
                lead = len(line) - len(line.lstrip(" "))
                if line.strip() and lead <= key_indent:
                    break
                if entry_indent is None:
                    entry_indent = lead
                if lead > entry_indent or (in_block and not line.strip()):
                    if out[j] is not None:      # continuation of a secret value: dropped
                        out[j] = None
                        hits.append((j + 1, "secret-data"))
                    j += 1
                    continue
                in_block = False
                em = re.match(r"""^(\s*)("[^"]*"|'[^']*'|[^:#]+?):(\s*)(.*?)\s*$""", line)
                if em:
                    value = em.group(4)
                    if value[:1] in ("|", ">"):
                        out[j] = f"{em.group(1)}{em.group(2)}: \"{REDACTED}\""
                        hits.append((j + 1, "secret-data"))
                        in_block = True
                    elif not is_placeholder(re.sub(r"\s+#.*$", "", value)):
                        out[j] = f"{em.group(1)}{em.group(2)}: {_quoted(value)}"
                        hits.append((j + 1, "secret-data"))
                j += 1
            i = j
    return out


# ------------------------------------------------------------------ JSON (whole text, JSON lines, embedded objects)
def _walk_json(node, found: set, inside_secret: bool = False) -> None:
    if isinstance(node, dict):
        is_secret = node.get("kind") == "Secret"
        for key, value in node.items():
            if is_secret and key in ("data", "stringData") and isinstance(value, dict):
                for v in value.values():
                    if isinstance(v, str) and not is_placeholder(v):
                        found.add(v)
                continue
            if isinstance(value, str):
                if sensitive_name(str(key)) and not is_placeholder(value):
                    found.add(value)
                elif value.lstrip().startswith(("{", "[")):
                    _walk_json_text(value, found)
            else:
                _walk_json(value, found)
        name, value = node.get("name"), node.get("value")
        if isinstance(name, str) and isinstance(value, str) and sensitive_name(name) and not is_placeholder(value):
            found.add(value)
    elif isinstance(node, list):
        for v in node:
            _walk_json(v, found)
    elif isinstance(node, str) and node.lstrip().startswith(("{", "[")):
        _walk_json_text(node, found)


def _walk_json_text(text: str, found: set) -> None:
    try:
        _walk_json(json.loads(text), found)
    except (ValueError, RecursionError):
        pass


def _json_secret_values(text: str) -> set:
    found: set = set()
    _walk_json_text(text, found)
    decoder = json.JSONDecoder()
    for line in text.splitlines():
        for start in [m.start() for m in re.finditer(r"[{\[]", line)][:8]:
            try:
                obj, _ = decoder.raw_decode(line[start:])
            except ValueError:
                continue
            _walk_json(obj, found)
            break
    return {v for v in found if len(v) >= _MIN_LITERAL}


# ------------------------------------------------------------------ generic line rules
_YAML_KV = re.compile(r"""^(\s*(?:-\s+)?)(["']?)([A-Za-z0-9_.\-]+)\2(\s*:[ \t]+)(.+?)(\s+#.*)?$""")
_JSON_KV = re.compile(r'"([A-Za-z0-9_.\-]+)"(\s*:\s*)"((?:[^"\\]|\\.)*)"')
# NAME=value in env dumps and `--set a.b.password=value`; values with ( [ { are code, not literals
_ENV_KV = re.compile(r"""(?<![A-Za-z0-9_$.-])([A-Za-z][A-Za-z0-9_.]*)=("?)([^\s"';,&|()\[\]{}]+)\2""")
_BEARER = re.compile(r"(?i)\b(bearer)(\s+)([A-Za-z0-9._~+/=-]{8,})")
# user:password@ in URLs; a raw password may contain '/' (base64), the '@' must be followed by a host
_URL_CRED = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s:/@<>]*):((?:(?!://)[^\s@<>])+)@(?=[A-Za-z0-9\[])")
_ENV_NAME_LINE = re.compile(r"""^(\s*)-\s+name:\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*$""")
_ENV_VALUE_LINE = re.compile(r"""^(\s*)value:(\s*)(.+?)\s*$""")
_PEM_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END ([A-Z0-9 ]*)PRIVATE KEY-----")


def _redact_line(line: str, hits: List[Tuple[int, str]], n: int) -> str:
    orig = line
    m = _YAML_KV.match(line)
    if m and sensitive_name(m.group(3)):
        value = m.group(5)
        if not is_placeholder(value) and value[:1] not in ("{", "[", "|", ">", "&", "*"):
            line = f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(2)}{m.group(4)}{_quoted(value)}{m.group(6) or ''}"
            hits.append((n, "sensitive-key"))
    line2 = _JSON_KV.sub(lambda k: (f'"{k.group(1)}"{k.group(2)}"{REDACTED}"'
                                    if sensitive_name(k.group(1)) and not is_placeholder(k.group(3)) else k.group(0)),
                         line)
    if line2 != line:
        hits.append((n, "sensitive-key"))
        line = line2
    def _env(k):
        if k.string[k.end():k.end() + 1] in ("(", "[", "{") and k.group(2) == "":
            return k.group(0)                 # code such as token=Buffer.from(...), not a literal
        if sensitive_name(k.group(1).rsplit(".", 1)[-1]) and not is_placeholder(k.group(3)):
            return f"{k.group(1)}={k.group(2)}{REDACTED}{k.group(2)}"
        return k.group(0)
    line2 = _ENV_KV.sub(_env, line)
    if line2 != line:
        hits.append((n, "env-value"))
        line = line2
    line2 = _BEARER.sub(lambda k: k.group(0) if is_placeholder(k.group(3)) else f"{k.group(1)}{k.group(2)}{REDACTED}",
                        line)
    if line2 != line:
        hits.append((n, "bearer-token"))
        line = line2
    line2 = _URL_CRED.sub(lambda k: (k.group(0) if is_placeholder(k.group(3))
                                     else f"{k.group(1)}{k.group(2)}:{REDACTED}@"), line)
    if line2 != line:
        hits.append((n, "url-credentials"))
        line = line2
    return line if line != orig else orig


def redact(text: str) -> Tuple[str, List[Tuple[int, str]]]:
    """Return (redacted text, [(line number, kind), ...]). Line numbers refer to the input."""
    hits: List[Tuple[int, str]] = []
    trailing_newline = text.endswith("\n")
    lines = text.split("\n")
    if trailing_newline:
        lines = lines[:-1]
    out = _redact_yaml_secrets(lines, hits)
    # Kubernetes env entries in YAML: `- name: SOME_TOKEN` followed by `value: literal`
    for i in range(len(lines) - 1):
        m = _ENV_NAME_LINE.match(lines[i])
        if not m or not sensitive_name(m.group(2)) or out[i + 1] is None:
            continue
        v = _ENV_VALUE_LINE.match(out[i + 1])
        if v and not is_placeholder(v.group(3)) and v.group(3)[:1] not in ("{", "[", "|", ">"):
            out[i + 1] = f"{v.group(1)}value:{v.group(2) or ' '}{_quoted(v.group(3))}"
            hits.append((i + 2, "env-value"))
    in_pem = False
    for i, line in enumerate(out):
        if line is None:
            continue
        if in_pem:
            if _PEM_END.search(line):
                in_pem = False
            else:
                out[i] = None
                hits.append((i + 1, "private-key"))
            continue
        b = _PEM_BEGIN.search(line)
        if b:
            out[i] = line[: b.end()] + f" {REDACTED} " + (line[_PEM_END.search(line).start():] if _PEM_END.search(line) else "")
            in_pem = not _PEM_END.search(line)
            hits.append((i + 1, "private-key"))
            continue
        out[i] = _redact_line(line, hits, i + 1)
    # values found structurally (JSON Secrets, sensitive JSON keys, env entries, last-applied annotations)
    literals = sorted(_json_secret_values(text), key=len, reverse=True)
    for i, line in enumerate(out):
        if line is None:
            continue
        new = line
        for value in literals:
            if value in new:
                new = new.replace(value, REDACTED)
        if new != line:
            out[i] = new
            hits.append((i + 1, "json-secret"))
    result = "\n".join(line for line in out if line is not None)
    if trailing_newline:
        result += "\n"
    return result, sorted(set(hits))


def redact_text(text: str) -> str:
    return redact(text)[0]


def findings(text: str) -> List[Tuple[int, str]]:
    return redact(text)[1]


# ------------------------------------------------------------------ high-entropy key-like tokens (check only)
_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/=_-])")


def _entropy(s: str) -> float:
    import collections
    import math
    counts = collections.Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def high_entropy_key(token: str) -> bool:
    """A random key: 32+ chars, mixed case and digits, >= 4.5 bits/char. Hex (hashes, HMAC signatures, digests,
    UIDs) tops out at 4 bits/char and is not a key on its own; repo paths and JSON pointers are skipped."""
    if re.fullmatch(r"[0-9a-fA-F]+", token):
        return False
    if "/" in token and (re.search(r"[a-z]{3,}[-_][a-z0-9]{2,}", token)
                         or re.search(r"(?:^|/)[a-z]{4,}/[a-z]{4,}(?:/|$)", token)):
        return False
    return _entropy(token) >= 4.5 and all(re.search(p, token) for p in (r"[a-z]", r"[A-Z]", r"\d"))


def check_findings(text: str) -> List[Tuple[int, str]]:
    """findings() plus lines that hold a high-entropy key-like token."""
    hits = list(findings(text))
    for n, line in enumerate(text.splitlines(), 1):
        if any(high_entropy_key(m.group(0)) for m in _TOKEN.finditer(line)):
            hits.append((n, "high-entropy key-like token"))
    return sorted(set(hits))


# ------------------------------------------------------------------ CLI
def _iter_files(paths: Iterable[str]) -> Iterable[Path]:
    for p in map(Path, paths):
        if p.is_dir():
            yield from (f for f in sorted(p.rglob("*")) if f.is_file())
        elif p.is_file():
            yield p


def _read(path: Path) -> Optional[str]:
    data = path.read_bytes()
    if b"\0" in data[:8192]:
        return None                       # binary
    return data.decode("utf-8", errors="replace")


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["capture"]:
        ap = argparse.ArgumentParser(prog="evidence_redact.py capture")
        ap.add_argument("--out", required=True, help="evidence file to write (redacted)")
        ap.add_argument("--append", action="store_true")
        ap.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command and arguments")
        a = ap.parse_args(argv[1:])
        cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
        if not cmd:
            ap.error("give the command after --")
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        text, hits = redact(proc.stdout + (("\n" + proc.stderr) if proc.stderr else ""))
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("a" if a.append else "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print(f"wrote {out} (exit {proc.returncode}, {len(hits)} redaction(s))", file=sys.stderr)
        return proc.returncode
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="report files that still hold secret values or high-entropy keys; exit 1 if any")
    ap.add_argument("--in-place", action="store_true", help="redact the given files in place")
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args(argv)
    if not a.check and not a.in_place:
        data = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        sys.stdout.buffer.write(redact_text(data).encode("utf-8"))
        return 0
    bad = 0
    for f in _iter_files(a.paths):
        text = _read(f)
        if text is None:
            continue
        new, hits = redact(text)
        if a.check:
            hits = check_findings(text)
        if not hits:
            continue
        if a.in_place:
            f.write_text(new, encoding="utf-8", newline="\n")
            print(f"redacted {f}: lines {', '.join(str(n) for n, _ in hits)}")
        else:
            bad += 1
            for n, kind in hits:
                print(f"{f}:{n}: {kind}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
