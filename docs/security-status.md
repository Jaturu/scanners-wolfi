# Security status

Grype and Trivy scanned `ghcr.io/jaturu/scanners:latest` for linux/amd64 and linux/arm64. Last updated 2026-12-09.

The nightly build scans each new image and rewrites this page when the findings change, or after a week. Each vulnerability is listed once, at the highest severity either scanner gives it.

| Vulnerability | Severity | Packages | Fixed in | Found by |
|---|---|---|---|---|
| GHSA-8r27-mm5g-38ww | High | github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (grype), github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (syft) | No fix yet | Grype and Trivy |
| CVE-2026-97044 | Unknown | golang.org/x/net v0.62.0 | 0.64.0 | Trivy |
| CVE-2026-97047 | Unknown | golang.org/x/net v0.62.0 | 0.64.0 | Trivy |
| GO-2026-5932 | Unknown | golang.org/x/crypto v0.58.0 (grype), golang.org/x/crypto v0.58.0 (syft) | 0.58.1-0.20261009181718-2f1f834330b2 | Grype and Trivy |
| GO-2026-6905 | Unknown | github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (grype), github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (syft) | No fix yet | Grype |
