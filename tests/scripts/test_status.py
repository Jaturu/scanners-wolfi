import json

import pytest

from scripts import status


def match(vuln, severity="High", related=(), fix=(), path="/usr/bin/syft"):
    return {
        "vulnerability": {"id": vuln, "severity": severity,
                          "fix": {"state": "fixed" if fix else "not-fixed", "versions": list(fix)}},
        "relatedVulnerabilities": [{"id": r} for r in related],
        "artifact": {"name": "example.org/lib", "version": "v1.0.0", "type": "go-module",
                     "locations": [{"path": path}]},
    }


def trivy(vuln, severity="HIGH", fix=""):
    return {"Results": [{"Vulnerabilities": [{
        "VulnerabilityID": vuln, "Severity": severity, "PkgName": "example.org/lib",
        "InstalledVersion": "v1.0.0", "FixedVersion": fix}]}]}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "docs").mkdir()
    (tmp_path / "README.md").write_text(
        "# x\n<!-- image-tags:start -->\n<!-- image-tags:end -->\n"
        "<!-- security-table:start -->\n<!-- security-table:end -->\nend\n")

    def run(day, matches, trivy_doc, distro="wolfi"):
        for platform in status.PLATFORMS:
            (tmp_path / f"grype-report.{platform}.json").write_text(
                json.dumps({"distro": {"name": distro}, "matches": matches}))
            (tmp_path / f"trivy-report.{platform}.json").write_text(json.dumps(trivy_doc))
        (tmp_path / "ref.json").write_text(json.dumps({"matches": [match("CVE-1", "Critical")]}))
        status.main(["--reports", ".", "--issues", "issues.json", "--day", day,
                     "--reference", "example.org/trivy:1=ref.json",
                     "--version", "trivy=0.77.0", "--version", "grype=v0.1.0", "--version", "syft=v1.0.0"])
        return (tmp_path / "README.md").read_text(), (tmp_path / "docs/security-status.md").read_text()
    return run


def test_a_finding_of_both_scanners_is_listed_once(repo, tmp_path):
    readme, page = repo("2026-01-01", [match("GHSA-x", "Medium", ["CVE-2026-1"], ["1.0.1"]),
                                       match("GHSA-x", "Medium", ["CVE-2026-1"], ["1.0.1"], "/usr/bin/grype")],
                        trivy("CVE-2026-1", "HIGH", "1.0.1"))
    assert page.count("CVE-2026-1") == 1
    assert ("| CVE-2026-1 | High | example.org/lib v1.0.0 (grype), example.org/lib v1.0.0 (syft) | 1.0.1 | "
            "Grype and Trivy |") in page
    # The README has Grype's own counts.
    assert "| **`ghcr.io/jaturu/scanners:latest`** | **0** | **0** | **1** | **0** |" in readme
    assert "| `latest` | `YYYYMMDD.HHMM` | 0.77.0 | 0.1.0 | 1.0.0 | Yes | Wolfi |" in readme
    assert readme.endswith("\nend\n")
    assert [i["title"] for i in json.loads((tmp_path / "issues.json").read_text())] == ["CVE-2026-1 in example.org/lib"]


def test_unfixed_findings_get_no_issue(repo, tmp_path):
    repo("2026-01-01", [match("CVE-2026-1")], trivy("CVE-2026-1"))
    assert json.loads((tmp_path / "issues.json").read_text()) == []


def test_date_alone_is_rewritten_after_a_week(repo):
    first = repo("2026-01-01", [], {})
    assert "No known vulnerabilities." in first[1]
    assert repo("2026-01-07", [], {}) == first
    assert "Last updated 2026-01-08." in repo("2026-01-08", [], {})[1]


def test_a_new_finding_is_written_at_once(repo):
    repo("2026-01-01", [], {})
    assert "CVE-2026-1" in repo("2026-01-02", [match("CVE-2026-1")], {})[1]


def test_an_unrecognized_image_is_refused(repo):
    with pytest.raises(SystemExit, match="Wolfi"):
        repo("2026-01-01", [], {}, distro="debian")
