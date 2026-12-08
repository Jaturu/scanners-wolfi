# Rebuilding

Trivy is the only program in the image that is compiled here. Each release of its
package can be rebuilt and compared with what was published. You need Docker, Git
and a Linux machine with an x86_64 or aarch64 processor. The examples use
`trivy-0.77.0-r0`.

```console
git clone https://github.com/Jaturu/scanners-wolfi
cd scanners-wolfi
git checkout trivy-0.77.0-r0
```

## What should match

- **The data hash** is the sha256 of the package's data section. It covers every
  file in the package and is the same in every build.
- **The apk file** has a different sha256 in every build. Each build signs the
  package with a new key and deletes the private half with the runner.

## From source

Builds the package for your machine's architecture and compares its data hash with
the release's `SHA256SUMS`:

```console
curl -fLO https://github.com/Jaturu/scanners-wolfi/releases/download/trivy-0.77.0-r0/SHA256SUMS
image/rebuild.sh source SHA256SUMS
```

The last line starts with `MATCH` or `DIFFERENT`. The source commit and the build
packages are pinned in [`image/trivy.yaml`](../image/trivy.yaml). Wolfi removes old
packages after some months. Use the archive after that.

## Offline

`ghcr.io/jaturu/scanners-inputs` has everything the build downloaded for both
architectures. This also needs `cosign` and `oras`.

```console
COSIGN_EXPERIMENTAL=1 cosign verify ghcr.io/jaturu/scanners-inputs:trivy-0.77.0-r0 \
  --certificate-identity https://github.com/Jaturu/scanners-wolfi/.github/workflows/trivy.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
oras pull ghcr.io/jaturu/scanners-inputs:trivy-0.77.0-r0 -o inputs
image/rebuild.sh offline inputs
```

| Path | Contents |
|------|----------|
| `apks/<arch>/` | The Wolfi packages of the build environment, as Wolfi signed them |
| `build-packages.<arch>.txt` | Their names and versions |
| `trivy.git.tar.gz` | The Trivy release commit |
| `gomod.tar.gz` | The Go modules, as Go's download cache |
| `packages/<arch>/` | The published packages |
| `SHA256SUMS.apks` | The file and data hashes of the published packages |
| `SHA256SUMS` | Checksums of all of the above |

melange is not in it. It runs from Chainguard's image, pinned by digest in
[`image/build.sh`](../image/build.sh).

## The rest of the image

Grype, Syft and the base packages are Wolfi's own builds. The `apko.lock.json`
attached to each image has the checksum of every package. The nightly build
assembles them twice on different runners and compares the digests.

The databases change every day and are not archived.
