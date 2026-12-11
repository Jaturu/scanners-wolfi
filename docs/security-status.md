# Security status

Grype and Trivy scanned `ghcr.io/jaturu/scanners:latest` for linux/amd64 and linux/arm64. Last updated 2026-12-11.

The nightly build scans each new image and rewrites this page when the findings change, or after a week. Each vulnerability is listed once, at the highest severity either scanner gives it.

| Vulnerability | Severity | Packages | Fixed in | Found by |
|---|---|---|---|---|
| GHSA-8r27-mm5g-38ww | High | github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (grype), github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (syft) | No fix yet | Grype and Trivy |
| CVE-2026-97044 | Unknown | golang.org/x/net v0.62.0 (trivy) | 0.64.0 | Grype and Trivy |
| CVE-2026-97047 | Unknown | golang.org/x/net v0.62.0 (trivy) | 0.64.0 | Grype and Trivy |
| GO-2026-6905 | Unknown | github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (grype), github.com/blakesmith/ar v0.0.0-20190502131153-809d4375e1fb (syft) | No fix yet | Grype |
