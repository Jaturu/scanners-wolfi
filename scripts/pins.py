#!/usr/bin/env python3
"""Move image/trivy.yaml to a Trivy release, with the newest Go and build packages.

The recipe changes when the release is newer, or when Wolfi has a newer build of
the Go version that Trivy's go.mod names. Otherwise it stays as it is.
Usage: scripts/pins.py v0.77.0
"""

from __future__ import annotations

import io
import re
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

RECIPE = Path("image/trivy.yaml")
SOURCE = "https://github.com/aquasecurity/trivy.git"
RAW = "https://raw.githubusercontent.com/aquasecurity/trivy"
WOLFI = "https://packages.wolfi.dev/os"
ARCHES = ("x86_64", "aarch64")


def numbers(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version))


def tag_commit(ls_remote: str, tag: str) -> str:
    """The commit a tag points to, in `git ls-remote --tags` output."""
    refs = {ref: sha for sha, ref in (line.split("\t") for line in ls_remote.splitlines())}
    name = f"refs/tags/{tag}"
    return refs.get(name + "^{}") or refs[name]


def go_package(go_mod: str) -> str:
    """Wolfi's package for the Go version line in a go.mod, such as go-1.27."""
    line = re.search(r"^go (\d+\.\d+)", go_mod, re.M)
    if not line:
        raise ValueError("no go version in go.mod")
    return f"go-{line.group(1)}"


def parse_index(text: str) -> dict[str, set[str]]:
    """Every version of every package in an APKINDEX."""
    versions: dict[str, set[str]] = {}
    for block in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        if "P" in fields and "V" in fields:
            versions.setdefault(fields["P"], set()).add(fields["V"])
    return versions


def newest_package(name: str, indexes: list[dict[str, set[str]]]) -> str:
    """The newest version that every architecture has."""
    common = set.intersection(*(index.get(name, set()) for index in indexes))
    if not common:
        raise ValueError(f"Wolfi has no {name}")
    return max(common, key=numbers)


def field(recipe: str, pattern: str) -> str:
    found = re.findall(pattern, recipe, re.M)
    if len(found) != 1:
        raise ValueError(f"expected one match for {pattern!r}, found {len(found)}")
    return found[0]


def update(recipe: str, version: str, commit: str, go: str, indexes: list[dict[str, set[str]]]) -> str:
    old = field(recipe, r'^  version: "(.*)"$')
    if numbers(version) < numbers(old):
        raise ValueError(f"Trivy {version} is older than {old} in the recipe")
    old_commit = field(recipe, r"^  commit: ([0-9a-f]{40})$")
    if version == old and commit != old_commit:
        raise ValueError(f"the v{version} tag moved from {old_commit} to {commit}")
    old_go = field(recipe, r"^      - (go-[\d.]+=\S+)$")
    new_go = f"{go}={newest_package(go, indexes)}"
    if version == old and new_go == old_go:
        return recipe

    epoch = int(field(recipe, r"^  epoch: (\d+)$")) + 1 if version == old else 0
    recipe = recipe.replace(f"      - {old_go}\n", f"      - {new_go}\n")
    recipe = re.sub(r"^(      - ([a-z0-9.-]+))=\S+$",
                    lambda m: f"{m.group(1)}={newest_package(m.group(2), indexes)}", recipe, flags=re.M)
    recipe = recipe.replace(f'  version: "{old}"', f'  version: "{version}"')
    recipe = re.sub(r"^  epoch: \d+$", f"  epoch: {epoch}", recipe, flags=re.M)
    return recipe.replace(old_commit, commit)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def fetch_index(arch: str) -> dict[str, set[str]]:
    with tarfile.open(fileobj=io.BytesIO(fetch(f"{WOLFI}/{arch}/APKINDEX.tar.gz"))) as tar:
        return parse_index(tar.extractfile("APKINDEX").read().decode())


def main() -> None:
    tag = sys.argv[1]
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise SystemExit(f"not a Trivy release tag: {tag}")
    refs = subprocess.run(["git", "ls-remote", "--tags", SOURCE, tag, tag + "^{}"],
                          check=True, capture_output=True, text=True).stdout
    commit = tag_commit(refs, tag)
    go = go_package(fetch(f"{RAW}/{commit}/go.mod").decode())
    old = RECIPE.read_text()
    new = update(old, tag[1:], commit, go, [fetch_index(arch) for arch in ARCHES])
    RECIPE.write_text(new)
    print("image/trivy.yaml updated" if new != old else "image/trivy.yaml is current")


if __name__ == "__main__":
    main()
