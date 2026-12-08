#!/usr/bin/env bash
# Checks a built image the way CI jobs use it: any user and no network.
# Usage: tests/image-test.sh <slim|full> <image>
set -euo pipefail

variant="${1:?variant}" image="${2:?image}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/npm" "$work/config" "$work/java"
cat > "$work/npm/package-lock.json" <<'J'
{"name": "t", "version": "1.0.0", "lockfileVersion": 3, "packages": {
  "": {"name": "t", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
  "node_modules/lodash": {"version": "4.17.20"}}}
J
printf 'FROM alpine:3.18\nCMD ["sh"]\n' > "$work/config/Dockerfile"
python3 - "$work/java/log4j-core-2.14.1.jar" <<'P'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as jar:
    jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0" + chr(10))
    jar.writestr("META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
                 "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n")
P
chmod -R a+rwX "$work"

run() { docker run --rm --network none --user 12345:12345 -e HOME=/tmp -v "$work:/work" "$image" "$@"; }
check() { # what, command...
    local what="$1"; shift
    if "$@" > "$work/log" 2>&1; then echo "ok   $what"; return; fi
    echo "FAIL $what" >&2; cat "$work/log" >&2; exit 1
}
finds() { local text="$1"; shift; run "$@" > "$work/out" && grep -q "$text" "$work/out"; }

check "tools start from sh -c" run sh -c 'trivy --version && grype version && syft version'
check "bash is the default command" test "$(docker inspect -f '{{join .Config.Cmd " "}}' "$image")" = bash
check "bash runs" run bash -c 'set -o pipefail; echo ok | cat'
check "libstdc++ for job containers" run sh -c 'test -e /usr/lib/libstdc++.so.6'
check "CA certificates" run sh -c 'test -s /etc/ssl/certs/ca-certificates.crt'
check "Grype database is valid" run grype db status
check "Trivy finds a library CVE" finds CVE-2021-23337 trivy fs --scanners vuln --format json npm
check "Trivy finds a misconfiguration" finds '"MisconfSummary"' trivy config --format json config
check "Grype finds a library CVE" finds GHSA-35jh-r3h4-6jhm grype dir:npm -o json
check "Grype reads Syft's SBOM" finds GHSA-35jh-r3h4-6jhm \
    sh -c 'syft -q dir:npm -o cyclonedx-json=sbom.json && grype -q sbom:sbom.json -o json'
check "Grype finds a Java CVE" finds GHSA-jfh8-c2jp-5v3q grype dir:java -o json
if [ "$variant" = full ]; then
    check "Trivy finds a Java CVE" finds CVE-2021-44228 trivy rootfs --scanners vuln --format json java
else
    check "slim has no Trivy Java database" run sh -c '! test -e /opt/scanners/trivy/java-db'
fi
