# Supply chain

| Artifact | Published at |
|----------|--------------|
| Image | `ghcr.io/jaturu/scanners`, for `linux/amd64` and `linux/arm64` |
| Trivy package | [GitHub releases](https://github.com/Jaturu/scanners-wolfi/releases) named `trivy-<version>-r<build>` |
| Inputs archive of each Trivy package | `ghcr.io/jaturu/scanners-inputs:trivy-<version>-r<build>` |

## What is in the image

| Part | Source |
|------|--------|
| Grype, Syft, bash, BusyBox, glibc | Wolfi's packages, the newest ones each night |
| Trivy | Built here with melange from the upstream release commit, unchanged |
| Databases and the Trivy checks bundle | Downloaded from Aqua Security and Anchore, pinned by digest or checksum |

## The nightly build

[`build.yml`](../.github/workflows/build.yml) runs at 01:17 US Eastern and on
changes to the build files.

1. `trivy` calls [`trivy.yml`](../.github/workflows/trivy.yml). When Trivy has a new
   release or Wolfi has a new build of its Go version, it builds the package on a
   native runner per architecture. Other runners repeat the build offline. If the
   data hashes match it releases the package and commits the new pins to
   [`image/trivy.yaml`](../image/trivy.yaml).
2. `base` resolves the newest Wolfi packages into an apko lock file and assembles
   the image without databases. It pins the databases. A hash of all inputs is
   compared with the `io.scanners.fingerprint` label on the published image. A
   variant whose hash is unchanged is skipped.
3. `build` assembles the base again on a native runner per architecture and
   compares its digest. It adds the databases, tests each variant offline as an
   arbitrary user, then scans the packages with the new image itself.
4. `publish` joins both platforms under the dated tag, signs them, attaches the
   SBOMs and reports, then moves `latest` or `slim`.
5. `status` updates the README tables and [Security status](security-status.md). It
   keeps an issue open for each High or Critical finding that has a fix. It also
   opens one when Wolfi is more than a week behind on Grype or Syft.
6. `cleanup` deletes all but the current and the previous build of each variant.

If a Trivy build fails, the night's image uses the last released package and the
run is marked as failed. The databases stay current that way.

Findings never block a build. A rebuild usually has more fixes than the image it
replaces.

The database layers are reproducible. When a database has not changed between
builds its layer digest stays the same, so registries and runners reuse it.

## Verifying an image

Signatures cover the index and each platform image. Images built before the move
to Wolfi are not signed.

```console
COSIGN_EXPERIMENTAL=1 cosign verify ghcr.io/jaturu/scanners:latest \
  --certificate-identity https://github.com/Jaturu/scanners-wolfi/.github/workflows/build.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`COSIGN_EXPERIMENTAL=1` makes cosign 3 look for the signature as an OCI referrer.

GitHub provenance:

```console
gh attestation verify oci://ghcr.io/jaturu/scanners:latest --repo Jaturu/scanners-wolfi
```

These are attached to each platform image:

| Material | Format |
|----------|--------|
| SBOM attestation | SPDX from apko, signed keyless |
| `sbom.cyclonedx.<platform>.json` | CycloneDX from Syft, with the Go modules in each tool |
| `grype-report.<platform>.json`, `trivy-report.<platform>.json` | Scan results at build time |
| `apko.lock.json` | Every Wolfi package with its checksum |

```console
digest="$(crane digest --platform linux/amd64 ghcr.io/jaturu/scanners:latest)"
oras discover "ghcr.io/jaturu/scanners@$digest"
```

`oras pull ghcr.io/jaturu/scanners@<digest>` downloads one of the listed artifacts.

## Verifying a Trivy package

```console
gh release download trivy-0.77.0-r0 -R Jaturu/scanners-wolfi -p '*.x86_64.apk'
gh attestation verify trivy-0.77.0-r0.x86_64.apk --repo Jaturu/scanners-wolfi
```
