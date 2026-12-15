"""Tests for collect_inputs.py (Part 4)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from collect_inputs import collect_inputs, main


def _init_git_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args):
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
             "-c", "commit.gpgsign=false", *args],
            check=True,
            capture_output=True,
        )

    git("init")
    (repo / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "init app")
    sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    return repo, sha


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_collect_git_deploys_and_notes_folder(tmp_path):
    repo, sha = _init_git_repo(tmp_path)

    deploys_file = tmp_path / "deploys.json"
    deploys_file.write_text(json.dumps({sha[:7]: "2026-10-09T11:42:00Z"}), encoding="utf-8")

    notes_dir = tmp_path / "notes"
    notes_dir.mkdir()
    (notes_dir / "INC-101.md").write_text(
        "# DB Pool Leak\n"
        "## Symptoms\nQueuePool limit reached\n"
        "## Root Cause\nMissing close()\n"
        "## Category\ndb_connection_pool_exhaustion\n"
        "## Fix\nRestored finally block\n",
        encoding="utf-8",
    )
    (notes_dir / "bad_note.txt").write_text("title: Incomplete note only\n", encoding="utf-8")

    out_dir = tmp_path / "out"
    report = collect_inputs(
        repo=repo,
        since="1 year ago",
        service="payment-service",
        deploys_file=deploys_file,
        incidents_source=notes_dir,
        out_dir=out_dir,
    )
    assert len(report.commits) == 1
    assert report.commits[0].deployed_at is not None
    assert len(report.incidents) == 1
    assert report.incidents[0].id == "INC-101"
    assert any("bad_note.txt" in w for w in report.warnings)
    assert (out_dir / "commits.json").is_file()
    assert (out_dir / "incidents.json").is_file()


def test_collect_csv_incidents_and_missing_summary(tmp_path):
    inc_csv = tmp_path / "incidents.csv"
    inc_csv.write_text(
        "id,title,symptoms,root_cause,category,fix\n"
        "INC-1,Disk full,No space left on device,Unrotated logs,disk_full,Enabled logrotate\n"
        "INC-2,Missing fields,only symptoms,,,\n",
        encoding="utf-8",
    )
    report = collect_inputs(incidents_source=inc_csv)
    assert len(report.incidents) == 1
    assert any("No git repository provided" in m for m in report.missing)
    assert any("No deploy-times file provided" in m for m in report.missing)
    assert any("row 3" in w for w in report.warnings)


def test_never_overwrites_without_force(tmp_path):
    inc_csv = tmp_path / "incidents.csv"
    inc_csv.write_text(
        "id,title,symptoms,root_cause,category,fix\n"
        "INC-1,Disk full,No space left,Logs,disk_full,Logrotate\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    target = out_dir / "incidents.json"
    target.write_text("ORIGINAL", encoding="utf-8")

    # Without --force: must fail and keep ORIGINAL intact
    rc = main(["--incidents-source", str(inc_csv), "--out-dir", str(out_dir)])
    assert rc == 1
    assert target.read_text(encoding="utf-8") == "ORIGINAL"

    # With --force: overwrites cleanly
    rc2 = main(["--incidents-source", str(inc_csv), "--out-dir", str(out_dir), "--force"])
    assert rc2 == 0
    assert json.loads(target.read_text(encoding="utf-8"))[0]["id"] == "INC-1"
