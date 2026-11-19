"""Check that every file path cited in the live-test evidence markdown exists.

Usage:
    python scripts/check_evidence_refs.py [--root docs/kubeheal/demo-evidence/live-test-2026-11-19]
                                          [extra markdown files...]

Scans markdown files for backticked tokens that look like file paths and prints
`MISSING <file>:<line> <reference>` for each one that cannot be found.
Exit code 0 and `OK n references checked` when nothing is missing, 1 otherwise,
2 on a usage error (unreadable root or extra file).

Default files: FINDINGS.md, every RESULT*.md and REPORT.md under the evidence root,
and docs/kubeheal/demo/*.md when that folder exists.

A reference is looked up, in order, relative to:
  1. the repository root,
  2. the evidence root,
  3. the folder that holds the markdown file (the step folder for a RESULT.md),
  4. the parent of the evidence root (docs/kubeheal/demo-evidence, which holds F5, F6, F7),
  5. any evidence folder named earlier on the same line (a FINDINGS row such as
     `07-baseline/30_x.txt`, `31_y.json` cites the second file inside 07-baseline).

Special forms:
  * `10_` (digits and underscore) means "a file whose name starts with this" inside the
    folder of the markdown file (or a folder named earlier on the same line).
  * `name...suffix` (a truncated name) is matched as `name*suffix` in the same places.

Ignored, to avoid false positives: URLs, wildcards (`30_*`), placeholders with angle
brackets or braces, absolute in-container paths (`/app/app.py`), leading-ellipsis paths,
and anything whose last segment does not end in a known file extension (so Redis keys,
annotation names and image tags are not mistaken for files). Fenced code blocks are skipped.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_ROOT = "docs/kubeheal/demo-evidence/live-test-2026-11-19"
DEMO_DOCS_DIR = "docs/kubeheal/demo"

# Only tokens ending in one of these look like file references.
KNOWN_EXTENSIONS = {
    "md", "txt", "json", "jsonl", "yaml", "yml", "py", "sh", "ps1", "log", "png", "jpg",
    "diff", "patch", "csv", "html", "js", "ts", "toml", "ini", "cfg", "tpl", "go",
}

_BACKTICK = re.compile(r"`([^`\n]+)`")
_PATH_CHARS = re.compile(r"^[A-Za-z0-9_.\-/]+$")
_PREFIX_REF = re.compile(r"^\d+_$")
_FENCE = re.compile(r"^\s*(```|~~~)")


def _extension_ok(token: str) -> bool:
    name = token.rsplit("/", 1)[-1]
    if "." not in name:
        return False
    return name.rsplit(".", 1)[-1].lower() in KNOWN_EXTENSIONS


def _clean(token: str) -> str:
    token = token.strip().rstrip(".,;:)")
    token = token.lstrip("(")
    if token.startswith("./"):
        token = token[2:]
    return token


def extract_candidates(code_span: str) -> list[str]:
    """Return the path-like references found in one backticked span."""
    span = code_span.strip()
    if not span:
        return []
    if "://" in span:
        return []
    words = span.split()
    found: list[str] = []
    for word in words:
        word = _clean(word)
        if not word or word.startswith("-") or word.startswith("/") or word.startswith("~"):
            continue
        if any(ch in word for ch in "*?<>{}[]=$|\"'"):
            continue
        if word.startswith("..."):
            continue
        if _PREFIX_REF.match(word):
            found.append(word)
            continue
        if not _PATH_CHARS.match(word):
            continue
        if not _extension_ok(word):
            continue
        found.append(word)
    return found


def _glob_escape(text: str) -> str:
    return text.replace("[", "[[]")


def _exists_in(base: Path, ref: str) -> bool:
    if _PREFIX_REF.match(ref):
        return base.is_dir() and any(p.name.startswith(ref) for p in base.iterdir())
    if "..." in ref:
        head, _, tail = ref.partition("...")
        pattern = _glob_escape(head) + "*" + _glob_escape(tail)
        parent = (base / pattern).parent
        if not parent.is_dir():
            return False
        return any(parent.glob((base / pattern).name))
    return (base / ref).exists()


def resolve(ref: str, bases: list[Path]) -> Path | None:
    """Return the base directory in which the reference resolves, or None."""
    for base in bases:
        try:
            if _exists_in(base, ref):
                return base
        except OSError:
            continue
    return None


def default_files(repo_root: Path, evidence_root: Path) -> list[Path]:
    files: list[Path] = []
    findings = evidence_root / "FINDINGS.md"
    if findings.is_file():
        files.append(findings)
    seen = set()
    for pattern in ("RESULT*.md", "REPORT.md"):
        for path in sorted(evidence_root.rglob(pattern)):
            if path not in seen:
                seen.add(path)
                files.append(path)
    demo_dir = repo_root / DEMO_DOCS_DIR
    if demo_dir.is_dir():
        files.extend(sorted(demo_dir.glob("*.md")))
    return files


def check_file(md_path: Path, repo_root: Path, evidence_root: Path) -> tuple[int, list[tuple[int, str]]]:
    """Return (references checked, [(line number, missing reference), ...])."""
    checked = 0
    missing: list[tuple[int, str]] = []
    base_order = [repo_root, evidence_root, md_path.parent, evidence_root.parent]
    in_fence = False
    text = md_path.read_text(encoding="utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        line_dirs: list[Path] = []
        for span in _BACKTICK.findall(line):
            for ref in extract_candidates(span):
                checked += 1
                bases = base_order + line_dirs
                if _PREFIX_REF.match(ref):
                    # a bare number prefix only means something inside a step folder
                    bases = [md_path.parent] + line_dirs
                hit = resolve(ref, bases)
                if hit is None:
                    missing.append((lineno, ref))
                    continue
                # remember evidence folders named on this line for later bare file names
                if "/" in ref and not _PREFIX_REF.match(ref):
                    target_dir = (hit / ref).parent
                    try:
                        target_dir.relative_to(evidence_root)
                    except ValueError:
                        continue
                    if target_dir != evidence_root and target_dir not in line_dirs:
                        line_dirs.append(target_dir)
    return checked, missing


def _display(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check that cited evidence files exist.")
    parser.add_argument("--root", default=DEFAULT_ROOT, help="evidence root folder")
    parser.add_argument("--repo-root", default=None, help="repository root (default: parent of scripts/)")
    parser.add_argument("extra", nargs="*", help="extra markdown files to scan")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[1]
    root_arg = Path(args.root)
    if root_arg.is_absolute() or root_arg.exists():
        evidence_root = root_arg.resolve()
    else:
        evidence_root = (repo_root / root_arg).resolve()
    if not evidence_root.is_dir():
        print(f"ERROR evidence root not found: {args.root}", file=sys.stderr)
        return 2

    files = default_files(repo_root, evidence_root)
    for extra in args.extra:
        path = Path(extra)
        if not path.exists() and not path.is_absolute() and (repo_root / path).exists():
            path = repo_root / path
        if not path.is_file():
            print(f"ERROR markdown file not found: {extra}", file=sys.stderr)
            return 2
        if path.resolve() not in {f.resolve() for f in files}:
            files.append(path)

    total = 0
    missing_count = 0
    for md_path in files:
        checked, missing = check_file(md_path.resolve(), repo_root, evidence_root)
        total += checked
        for lineno, ref in missing:
            missing_count += 1
            print(f"MISSING {_display(md_path, repo_root)}:{lineno} {ref}")
    if missing_count:
        print(f"{missing_count} missing of {total} references checked", file=sys.stderr)
        return 1
    print(f"OK {total} references checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
