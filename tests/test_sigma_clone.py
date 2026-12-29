"""Tests for downloading the SigmaHQ repo, using a small local repo in its place."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import sigmagen.ingestion.sigma as sigma


@pytest.fixture()
def target(tmp_path: Path, monkeypatch) -> Path:
    """Point SigmaGen at a local copy of the repo layout and return the clone folder."""
    origin = tmp_path / "origin"
    for name in ("rules/a.yml", "rules-threat-hunting/b.yml", "regression_data/big.json"):
        path = origin / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("title: x\n", encoding="utf-8")
    git = ["git", "-C", str(origin), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "x"], check=True)
    subprocess.run([*git, "config", "uploadpack.allowFilter", "true"], check=True)
    clone = tmp_path / "sigma" / "sigma"
    monkeypatch.setattr(sigma, "SIGMA_REPO_URL", origin.as_uri())
    monkeypatch.setattr(sigma, "SIGMA_REPO_DIR", clone)
    monkeypatch.setattr(sigma, "_download_zip_fallback", lambda: pytest.fail("git clone failed"))
    return clone


def test_only_rules_are_fetched_until_more_is_asked_for(target: Path) -> None:
    sigma.clone_sigma_repo()
    assert (target / "rules" / "a.yml").exists()
    assert not (target / "regression_data").exists()

    sigma.clone_sigma_repo(full_corpus=True)
    assert (target / "rules-threat-hunting" / "b.yml").exists()


def test_empty_folder_is_not_mistaken_for_a_finished_download(target: Path) -> None:
    target.mkdir(parents=True)
    sigma.clone_sigma_repo()
    assert (target / "rules" / "a.yml").exists()
