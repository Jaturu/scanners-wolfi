# Security status

Grype and Trivy scanned `ghcr.io/jaturu/scanners:latest` for linux/amd64 and linux/arm64. Last updated 2026-12-18.

The nightly build scans each new image and rewrites this page when the findings change, or after a week. Each vulnerability is listed once, at the highest severity either scanner gives it.

| Vulnerability | Severity | Packages | Fixed in | Found by |
|---|---|---|---|---|
| CVE-2026-136270 | High | glibc-2.44 2.44-r37 | No fix yet | Grype |
| CVE-2026-146837 | High | glibc-2.44 2.44-r37 | No fix yet | Grype |
| CVE-2026-146838 | High | glibc-2.44 2.44-r37 | No fix yet | Grype |
| CVE-2026-97044 | High | golang.org/x/net v0.62.0 (trivy), trivy 0.77.0-r0 | 0.64.0 | Grype and Trivy |
| CVE-2026-97047 | High | golang.org/x/net v0.62.0 (trivy) | 0.64.0 | Grype and Trivy |
| CVE-2026-145112 | Low | glibc-2.44 2.44-r37 | No fix yet | Grype |
| GHSA-h87h-c7mg-j78c | Unknown | trivy 0.77.0-r0 | 0.77.0-r2 | Grype |
| GO-2026-7051 | Unknown | trivy 0.77.0-r0 | 0.77.0-r2 | Grype |
