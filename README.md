# scanners-wolfi

[![Nightly build](https://github.com/Jaturu/scanners-wolfi/actions/workflows/build.yml/badge.svg)](https://github.com/Jaturu/scanners-wolfi/actions/workflows/build.yml)
[![Vulnerabilities](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Jaturu/scanners-wolfi/main/docs/security-status.json)](docs/security-status.md)
[![Rescanned](https://img.shields.io/github/last-commit/Jaturu/scanners-wolfi/main?path=docs%2Fsecurity-status.md&label=rescanned)](docs/security-status.md)
[![Signed](https://img.shields.io/badge/signed-cosign%20keyless-blue)](docs/supply-chain.md#verifying-an-image)

A container image on [Wolfi](https://wolfi.dev) with
[Trivy](https://github.com/aquasecurity/trivy),
[Grype](https://github.com/anchore/grype) and
[Syft](https://github.com/anchore/syft). The vulnerability databases are already
inside it. CI jobs can scan without downloading them and without reaching
upstream servers.

The image is published as `ghcr.io/jaturu/scanners` for amd64 and arm64. It is
rebuilt every night when a tool, a database or a Wolfi package has changed.

## Image tags

<!-- image-tags:start -->
| Tag | Trivy | Grype | Syft | Trivy Java database | Base |
|---|---|---|---|---|---|
| `latest` | 0.77.0 | 0.124.0 | 1.58.0 | Yes | Wolfi |
| `slim` | 0.77.0 | 0.124.0 | 1.58.0 | No | Wolfi |
<!-- image-tags:end -->

Both have the Trivy vulnerability database, the Trivy checks bundle and the Grype
database. They move to each new build.

Each build also has a dated tag in UTC such as `20261208.2004` or
`20261208.2004-slim`. Only the current and the previous build are kept. Use the
dated tag to go back one build and not as a permanent pin.

Use `latest` if anything you scan may contain Java archives (JAR, WAR, EAR).
In `slim`, Trivy fails with `The first run cannot skip downloading Java DB`
when it finds one. Grype works the same in both variants.

`latest` takes about 9.6 GB on disk and `slim` about 7 GB. Layers are zstd
compressed, so the download is much smaller. Pulling requires Docker 23 or
newer, or containerd 1.5 or newer.

## Security

Every image is signed with cosign (keyless) and published with SBOMs, scan
reports and provenance. [Supply chain](docs/supply-chain.md) has the commands to
verify one.

Trivy is built from source here, because Wolfi no longer packages it. Each build
is repeated offline before it is released, and
[Rebuilding](docs/rebuilding.md) shows how to do that yourself.

<!-- security-table:start -->
| Image | Critical | High | Medium | Low |
|---|---|---|---|---|
| `ghcr.io/jaturu/scanners:latest` | 0 | 3 | 0 | 1 |
| `ghcr.io/aquasecurity/trivy:0.77.0` | 0 | 11 | 8 | 1 |
| **`ghcr.io/anchore/grype:v0.124.0`** | **0** | **1** | **0** | **0** |
| **`ghcr.io/anchore/syft:v1.58.0`** | **0** | **1** | **0** | **0** |

Known vulnerabilities for linux/amd64 found by Grype on 2026-12-22. Each one counts once. The first row has all three tools, and `slim` has the same packages. The others are the images each project publishes for its own tool. [Full findings](docs/security-status.md) from Grype and Trivy.
<!-- security-table:end -->

## Usage

As a job container in GitHub Actions:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    container: ghcr.io/jaturu/scanners:latest
    steps:
      - uses: actions/checkout@v7
      - run: trivy fs --scanners vuln --exit-code 1 --severity HIGH,CRITICAL .
      - run: grype dir:. --fail-on high
```

Scanning an image you just built, from the runner:

```sh
docker save myapp:ci -o myapp.tar
docker run --rm -v "$PWD:/work" ghcr.io/jaturu/scanners:latest \
  trivy image --input /work/myapp.tar
docker run --rm -v "$PWD:/work" ghcr.io/jaturu/scanners:latest \
  grype docker-archive:/work/myapp.tar
```

Syft needs no database. An SBOM it writes can go straight to Grype:

```sh
docker run --rm -v "$PWD:/work" ghcr.io/jaturu/scanners:latest \
  sh -c 'syft docker-archive:/work/myapp.tar -o cyclonedx-json=/work/sbom.json \
    && grype sbom:/work/sbom.json'
```

The image sets these so the tools stay offline:

```
TRIVY_CACHE_DIR=/opt/scanners/trivy
TRIVY_SKIP_DB_UPDATE=true
TRIVY_SKIP_JAVA_DB_UPDATE=true
TRIVY_SKIP_CHECK_UPDATE=true
GRYPE_DB_CACHE_DIR=/opt/scanners/grype
GRYPE_DB_AUTO_UPDATE=false
GRYPE_CHECK_FOR_APP_UPDATE=false
SYFT_CHECK_FOR_APP_UPDATE=false
```

The image runs as any UID. Trivy writes its scan cache under
`/opt/scanners/trivy`, which is world-writable. The image has bash and BusyBox
but no package manager.

## Limits

- Grype refuses a database older than 120 hours (its default). If nightly
  builds stop, scans with Grype start failing after five days instead of
  silently using stale data.
- The Trivy checks bundle used by misconfiguration scans (`trivy config`,
  `--scanners misconfig`) is pinned to major version 2, the version current
  Trivy releases expect. A future Trivy release that moves to a new major
  version needs `TRIVY_CHECKS_REPO` in the Dockerfile updated.

## Documentation

- [Supply chain](docs/supply-chain.md): how the image is built, signed and verified
- [Rebuilding](docs/rebuilding.md): build the Trivy package again and compare hashes
- [Security status](docs/security-status.md): findings in the current image

## Development

```sh
image/build.sh load                  # scanners:slim and scanners:full for this machine
tests/image-test.sh slim scanners:slim
tests/image-test.sh full scanners:full
pip install -r requirements-dev.txt && pytest
```

Local builds need Docker and `jq`. They download the latest databases without
pinning. Docker caches that step, so run `docker builder prune` to fetch new ones.

`build.yml` can be run by hand with `force` to rebuild both variants. On a branch
it builds, tests and scans but publishes nothing.
