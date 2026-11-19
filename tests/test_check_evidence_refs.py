"""The evidence reference checker is tested on a tiny temporary tree; it never touches a cluster."""
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import check_evidence_refs as checker

SCRIPT = Path(checker.__file__).resolve()


def _write(path: Path, text: str = "x\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture()
def tree(tmp_path):
    """repo/ with an evidence root holding two step folders and a repo-level file."""
    repo = tmp_path / "repo"
    root = repo / "docs" / "kubeheal" / "demo-evidence" / "live-test"
    _write(repo / "agents" / "mod.py")
    _write(repo / "docs" / "kubeheal" / "demo-evidence" / "F5" / "runner.py")
    _write(root / "01-tour" / "00_times.txt")
    _write(root / "01-tour" / "10_approvals.json")
    _write(root / "01-tour" / "11_other.json")
    _write(root / "02-step" / "30_runner_output.txt")
    _write(root / "02-step" / "deadman_6717abcd1234.txt")
    return repo, root


def _run(repo, root, *extra):
    return checker.main(["--repo-root", str(repo), "--root", str(root), *extra])


def test_ok_when_all_references_exist(tree, capsys):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md",
           "Window `00_times.txt`, file `10_approvals.json`, code `agents/mod.py`, "
           "evidence `02-step/30_runner_output.txt`, runner `F5/runner.py`.\n")
    assert _run(repo, root) == 0
    assert capsys.readouterr().out.strip() == "OK 5 references checked"


def test_missing_reference_is_reported_with_file_and_line(tree, capsys):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md", "line one\nsee `00_times.txt` and `99_gone.txt`\n")
    assert _run(repo, root) == 1
    out = capsys.readouterr().out.strip().splitlines()
    assert out == ["MISSING docs/kubeheal/demo-evidence/live-test/01-tour/RESULT.md:2 99_gone.txt"]


def test_step_folder_relative_name_does_not_resolve_in_another_folder(tree, capsys):
    repo, root = tree
    _write(root / "02-step" / "RESULT.md", "`00_times.txt` lives in 01-tour only\n")
    assert _run(repo, root) == 1
    assert "02-step/RESULT.md:1 00_times.txt" in capsys.readouterr().out


def test_prefix_reference_matches_file_start(tree, capsys):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md", "Evidence: `10_` to `11_`.\n")
    assert _run(repo, root) == 0
    assert "OK 2 references checked" in capsys.readouterr().out


def test_prefix_reference_without_match_is_missing(tree, capsys):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md", "Evidence: `10_` and `55_`.\n")
    assert _run(repo, root) == 1
    out = capsys.readouterr().out
    assert "RESULT.md:1 55_" in out
    assert "RESULT.md:1 10_" not in out


def test_truncated_name_with_ellipsis_is_matched_as_glob(tree, capsys):
    repo, root = tree
    _write(root / "02-step" / "RESULT.md", "`deadman_6717...txt` and `deadman_ffff...txt`\n")
    assert _run(repo, root) == 1
    out = capsys.readouterr().out
    assert "deadman_ffff...txt" in out
    assert "deadman_6717...txt" not in out


def test_wildcards_placeholders_urls_and_non_paths_are_ignored(tree, capsys):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md",
           "`30_*` `40_ledger_after_*.jsonl` `GET /api/incidents/<id>` `<run>/x.json` "
           "`http://localhost:3000/a.json` `/app/app.py` `.../000002-baseline_promoted.json` "
           "`kubeheal.io/revision` `baseline.prod.victim-app` `victim-app:b2026` `3e2a392b...` "
           "`security-5.0.0-c6fa12d8` `kubeheal:contain:*`\n")
    assert _run(repo, root) == 0
    assert capsys.readouterr().out.strip() == "OK 0 references checked"


def test_command_span_checks_only_the_path_word(tree, capsys):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md", "Runner `agents/mod.py --timeout-s 120` exit 0.\n")
    assert _run(repo, root) == 0
    assert "OK 1 references checked" in capsys.readouterr().out


def test_fenced_code_blocks_are_skipped(tree, capsys):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md", "```\n`nothing/here.txt`\n```\n`00_times.txt`\n")
    assert _run(repo, root) == 0
    assert "OK 1 references checked" in capsys.readouterr().out


def test_findings_row_bare_name_resolves_in_folder_named_earlier_on_the_line(tree, capsys):
    repo, root = tree
    _write(root / "FINDINGS.md",
           "| 1 | thing | `01-tour/10_approvals.json`, `11_other.json` | open |\n"
           "| 2 | other | `11_other.json` | open |\n")
    assert _run(repo, root) == 1
    out = capsys.readouterr().out.strip().splitlines()
    assert out == ["MISSING docs/kubeheal/demo-evidence/live-test/FINDINGS.md:2 11_other.json"]


def test_repo_root_reference_in_findings_resolves(tree, capsys):
    repo, root = tree
    _write(root / "FINDINGS.md", "| 1 | x | `agents/mod.py`, `agents/nope.py` | open |\n")
    assert _run(repo, root) == 1
    out = capsys.readouterr().out
    assert "FINDINGS.md:1 agents/nope.py" in out
    assert "agents/mod.py" not in out


def test_extra_markdown_file_is_scanned(tree, tmp_path, capsys):
    repo, root = tree
    extra = _write(tmp_path / "extra.md", "`01-tour/10_approvals.json` and `01-tour/missing.json`\n")
    assert _run(repo, root, str(extra)) == 1
    out = capsys.readouterr().out
    assert f"{extra.as_posix()}:1 01-tour/missing.json" in out


def test_demo_docs_folder_is_scanned_by_default(tree, capsys):
    repo, root = tree
    _write(repo / "docs" / "kubeheal" / "demo" / "NOTE.md", "`01-tour/10_approvals.json` `01-tour/lost.md`\n")
    assert _run(repo, root) == 1
    assert "docs/kubeheal/demo/NOTE.md:1 01-tour/lost.md" in capsys.readouterr().out


def test_result_variants_and_report_are_scanned(tree, capsys):
    repo, root = tree
    _write(root / "02-step" / "RESULT_extra.md", "`nothing_a.txt`\n")
    _write(root / "02-step" / "REPORT.md", "`nothing_b.txt`\n")
    assert _run(repo, root) == 1
    out = capsys.readouterr().out
    assert "RESULT_extra.md:1 nothing_a.txt" in out
    assert "REPORT.md:1 nothing_b.txt" in out


def test_usage_errors_exit_2(tree, tmp_path, capsys):
    repo, root = tree
    assert checker.main(["--repo-root", str(repo), "--root", str(repo / "no-such-root")]) == 2
    assert _run(repo, root, str(tmp_path / "absent.md")) == 2
    assert capsys.readouterr().out == ""


def test_exit_codes_through_a_real_process(tree):
    repo, root = tree
    _write(root / "01-tour" / "RESULT.md", "`00_times.txt`\n")
    base = [sys.executable, str(SCRIPT), "--repo-root", str(repo), "--root", str(root)]
    ok = subprocess.run(base, capture_output=True, text=True, timeout=60)
    assert ok.returncode == 0
    assert ok.stdout.strip() == "OK 1 references checked"
    _write(root / "01-tour" / "RESULT.md", "`00_times.txt` `gone.json`\n")
    bad = subprocess.run(base, capture_output=True, text=True, timeout=60)
    assert bad.returncode == 1
    assert "MISSING " in bad.stdout and "gone.json" in bad.stdout
