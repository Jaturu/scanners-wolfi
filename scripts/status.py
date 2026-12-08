#!/usr/bin/env python3
"""Write the README tables, the badge and docs/security-status.md from a build's scans.

--reports holds grype-report.<platform>.json and trivy-report.<platform>.json for
linux-amd64 and linux-arm64. The files are left alone when only the date would
change, unless the page is a week old.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import date
from pathlib import Path

IMAGE = "ghcr.io/jaturu/scanners"
PLATFORMS = ("linux-amd64", "linux-arm64")
COLUMNS = ("Critical", "High", "Medium", "Low")
RANK = {name: i for i, name in enumerate((*COLUMNS, "Negligible", "Unknown"))}
PAGE, BADGE, README = Path("docs/security-status.md"), Path("docs/security-status.json"), Path("README.md")


def severity(value: str | None) -> str:
    name = (value or "Unknown").capitalize()
    return name if name in RANK else "Unknown"


def program(path: str) -> str:
    return Path(path).name if path else ""


def grype_findings(doc: dict) -> list[dict]:
    """One entry per match, under its CVE when the advisory names one."""
    found = []
    for match in doc["matches"]:
        vuln, artifact = match["vulnerability"], match["artifact"]
        ids = [vuln["id"], *(r["id"] for r in match.get("relatedVulnerabilities") or [])]
        where = next((program(loc["path"]) for loc in artifact.get("locations") or []), "")
        package = f"{artifact['name']} {artifact['version']}"
        # A Go module is listed with the program it is compiled into.
        if artifact["type"] == "go-module" and where:
            package += f" ({where})"
        fix = vuln.get("fix") or {}
        found.append({
            "id": next((i for i in ids if i.startswith("CVE-")), vuln["id"]),
            "severity": severity(vuln.get("severity")), "package": package,
            "fix": ", ".join(fix.get("versions") or []) if fix.get("state") == "fixed" else "",
        })
    return found


def trivy_findings(doc: dict) -> list[dict]:
    return [{
        "id": vuln["VulnerabilityID"], "severity": severity(vuln.get("Severity")),
        "package": f"{vuln['PkgName']} {vuln['InstalledVersion']}", "fix": vuln.get("FixedVersion") or "",
    } for result in doc.get("Results") or [] for vuln in result.get("Vulnerabilities") or []]


def merge(sources: list[tuple[str, list[dict]]]) -> list[dict]:
    """One entry per vulnerability, at the highest severity any source gives it."""
    merged: dict[str, dict] = {}
    for scanner, found in sources:
        for item in found:
            entry = merged.setdefault(item["id"], {
                "id": item["id"], "severity": item["severity"], "packages": {}, "fix": "", "scanners": []})
            if RANK[item["severity"]] < RANK[entry["severity"]]:
                entry["severity"] = item["severity"]
            entry["packages"].setdefault(scanner, set()).add(item["package"])
            entry["fix"] = entry["fix"] or item["fix"]
            if scanner not in entry["scanners"]:
                entry["scanners"].append(scanner)
    for entry in merged.values():
        # Grype also names the program, so its package list wins.
        packages = entry["packages"]
        entry["packages"] = sorted(packages.get("Grype") or packages["Trivy"])
    return sorted(merged.values(), key=lambda e: (RANK[e["severity"]], e["id"]))


def count(found: list[dict]) -> tuple[int, ...]:
    return tuple(sum(e["severity"] == c for e in found) for c in COLUMNS)


def security_table(own: tuple[int, ...], references: list[tuple[str, tuple[int, ...]]], day: str) -> str:
    rows = [(f"{IMAGE}:latest", own), *references]
    best = min(counts for _, counts in rows)
    lines = ["| Image | " + " | ".join(COLUMNS) + " |", "|---|" + "---|" * len(COLUMNS)]
    for label, counts in rows:
        cells = [f"`{label}`", *map(str, counts)]
        lines.append("| " + " | ".join(f"**{c}**" if counts == best else c for c in cells) + " |")
    return "\n".join([*lines, "", (
        f"Known vulnerabilities for linux/amd64 found by Grype on {day}. Each one counts once. The first row "
        "has all three tools, and `slim` has the same packages. The others are the images each project "
        "publishes for its own tool. [Full findings](docs/security-status.md) from Grype and Trivy.")])


def tags_table(versions: dict[str, str]) -> str:
    tools = " | ".join(versions[t].removeprefix("v") for t in ("trivy", "grype", "syft"))
    return "\n".join([
        "| Moving tag | Fixed tags | Trivy | Grype | Syft | Trivy Java database | Base |",
        "|---|---|---|---|---|---|---|",
        f"| `latest` | `YYYYMMDD.HHMM` | {tools} | Yes | Wolfi |",
        f"| `slim` | `YYYYMMDD.HHMM-slim` | {tools} | No | Wolfi |",
    ])


def page(found: list[dict], day: str) -> str:
    lines = [
        "# Security status", "",
        f"Grype and Trivy scanned `{IMAGE}:latest` for linux/amd64 and linux/arm64. Last updated {day}.", "",
        "The nightly build scans each new image and rewrites this page when the findings change, or after a "
        "week. Each vulnerability is listed once, at the highest severity either scanner gives it.", "",
    ]
    if not found:
        return "\n".join([*lines, "No known vulnerabilities."]) + "\n"
    lines += ["| Vulnerability | Severity | Packages | Fixed in | Found by |", "|---|---|---|---|---|"]
    lines += [f"| {e['id']} | {e['severity']} | {', '.join(e['packages'])} | {e['fix'] or 'No fix yet'} | "
              f"{' and '.join(e['scanners'])} |" for e in found]
    return "\n".join(lines) + "\n"


def badge(counts: tuple[int, ...]) -> str:
    color = next((c for c, n in zip(("red", "orange", "yellow", "yellowgreen"), counts, strict=True) if n),
                 "brightgreen")
    message = ", ".join(f"{n} {c.lower()}" for n, c in zip(counts, COLUMNS, strict=True))
    return json.dumps({"schemaVersion": 1, "label": "vulnerabilities", "message": message, "color": color},
                      indent=2) + "\n"


def issues(found: list[dict]) -> list[dict]:
    return [{
        "title": f"{e['id']} in {', '.join(sorted({p.split()[0] for p in e['packages']}))}",
        "body": f"The nightly scan found {e['id']} ({e['severity']}) in {', '.join(e['packages'])}.\n\n"
                f"Fixed in {e['fix']}. A nightly build picks it up once Wolfi or the tool's release has the fix.\n\n"
                "This issue closes itself once a scan no longer finds it.\n",
    } for e in found if e["severity"] in ("Critical", "High") and e["fix"]]


def replace_block(text: str, name: str, block: str) -> str:
    start, end = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
    if text.count(start) != 1 or text.count(end) != 1:
        raise SystemExit(f"README markers for {name} not found")
    head, rest = text.split(start)
    return f"{head}{start}\n{block}\n{end}{rest.split(end)[1]}"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--reference", action="append", default=[], metavar="IMAGE=GRYPE_JSON")
    parser.add_argument("--version", action="append", default=[], metavar="TOOL=VERSION")
    parser.add_argument("--issues", type=Path, required=True)
    parser.add_argument("--day", default=date.today().isoformat())
    args = parser.parse_args(argv)

    def load(path: Path | str) -> dict:
        return json.loads(Path(path).read_text())

    sources, own = [], ()
    for platform in PLATFORMS:
        doc = load(args.reports / f"grype-report.{platform}.json")
        if (doc.get("distro") or {}).get("name") != "wolfi":
            raise SystemExit(f"Grype did not recognize the {platform} image as Wolfi")
        found = grype_findings(doc)
        if platform == "linux-amd64":
            own = count(merge([("Grype", found)]))
        sources += [("Grype", found), ("Trivy", trivy_findings(load(args.reports / f"trivy-report.{platform}.json")))]
    found = merge(sources)
    references = []
    for item in args.reference:
        label, path = item.rsplit("=", 1)
        references.append((label, count(merge([("Grype", grype_findings(load(path)))]))))
    versions = dict(v.split("=", 1) for v in args.version)
    args.issues.write_text(json.dumps(issues(found), indent=2) + "\n")

    def render(day: str) -> dict[Path, str]:
        text = replace_block(README.read_text(), "image-tags", tags_table(versions))
        text = replace_block(text, "security-table", security_table(own, references, day))
        return {README: text, PAGE: page(found, day), BADGE: badge(own)}

    current = PAGE.read_text() if PAGE.exists() else ""
    last = re.search(r"Last updated (\d{4}-\d\d-\d\d)\.", current)
    if last and (date.fromisoformat(args.day) - date.fromisoformat(last.group(1))).days < 7 and all(
            path.exists() and path.read_text() == text for path, text in render(last.group(1)).items()):
        print("No change")
        return
    for path, text in render(args.day).items():
        path.write_text(text)
    print("Updated")


if __name__ == "__main__":
    main()
