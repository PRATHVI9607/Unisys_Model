"""Run before any push: gitleaks on the commits that are not on any remote yet, plus the evidence secret check.

    python scripts/check_before_push.py                         current branch, commits not on any remote
    python scripts/check_before_push.py --branch demo           another local branch
    python scripts/check_before_push.py --range origin/kubeheal-demo..demo

Exit 0 only when gitleaks reports no leaks in the range AND no tracked file under docs/kubeheal/ at the branch tip
holds a secret value or a high-entropy key (scripts/evidence_redact.py). Secret values are never printed: gitleaks
runs with --redact and the evidence check reports file:line:kind only. Read-only: it changes no file, ref or remote.
Known, reviewed gitleaks false positives are listed by fingerprint in .gitleaksignore at the repo root.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import evidence_redact as er  # noqa: E402


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=True).stdout.decode(
        "utf-8", errors="replace")


def gitleaks_exe() -> str | None:
    found = shutil.which("gitleaks")
    if found:
        return found
    winget = Path.home() / "AppData/Local/Microsoft/WinGet/Packages"
    for candidate in winget.glob("Gitleaks.Gitleaks_*/gitleaks.exe") if winget.is_dir() else []:
        return str(candidate)
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--branch", help="local branch to check (default: the checked-out branch)")
    ap.add_argument("--range", dest="rev_range", help="explicit git log range, for example origin/x..y")
    a = ap.parse_args(argv)

    branch = a.branch or git("rev-parse", "--abbrev-ref", "HEAD").strip()
    tip = f"refs/heads/{branch}" if a.branch or branch != "HEAD" else "HEAD"
    log_opts = a.rev_range or f"{tip} --not --remotes"
    tip_for_tree = a.rev_range.split("..")[-1] if a.rev_range and ".." in a.rev_range else tip
    count = git("rev-list", "--count", *log_opts.split()).strip()
    print(f"range: {log_opts} ({count} commit(s) not yet on a remote)")

    ok = True
    exe = gitleaks_exe()
    if not exe:
        print("FAIL gitleaks not found (winget install Gitleaks.Gitleaks, or put it on PATH)")
        ok = False
    elif count == "0":
        print("gitleaks: nothing to scan")
    else:
        proc = subprocess.run([exe, "git", "--redact", "--no-banner", "--no-color", "--log-level", "warn",
                               f"--log-opts={log_opts}", str(ROOT)], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", cwd=str(ROOT))
        out = (proc.stdout + proc.stderr).strip()
        if proc.returncode == 0:
            print("gitleaks: no leaks found")
        else:
            ok = False
            print(f"FAIL gitleaks exit {proc.returncode} (values redacted):\n{out}")

    problems = []
    for path in git("ls-tree", "-r", "--name-only", "-z", tip_for_tree, "--", "docs/kubeheal").split("\0"):
        if not path:
            continue
        data = subprocess.run(["git", "-C", str(ROOT), "show", f"{tip_for_tree}:{path}"], capture_output=True).stdout
        if b"\0" in data[:8192]:
            continue
        problems += [f"  {path}:{n}: {kind}" for n, kind in er.check_findings(data.decode("utf-8", errors="replace"))]
    if problems:
        ok = False
        print(f"FAIL evidence check at {tip_for_tree}: secret values or high-entropy keys in tracked docs/kubeheal files:")
        print("\n".join(problems))
    else:
        print(f"evidence check at {tip_for_tree}: docs/kubeheal is clean")

    print("RESULT: OK to push" if ok else "RESULT: DO NOT PUSH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
