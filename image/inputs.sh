#!/usr/bin/env bash
# Collects everything the Trivy build downloaded, so a release can be rebuilt
# after upstream moves on. Run after image/build.sh apk. Writes $OUT/inputs:
#   apks/<arch>/                 the Wolfi packages of the build environment
#   build-packages.<arch>.txt    their names and versions
#   trivy.git.tar.gz             the Trivy release commit
#   gomod.tar.gz                 the Go modules, as Go's download cache
#   packages/<arch>/             the apks, with SHA256SUMS.apks and the public keys
set -euo pipefail

OUT="${OUT:-image/out}"
in="$OUT/inputs"
rm -rf "$in" && mkdir -p "$in"

for log in "$OUT"/build-*.log; do
    arch="${log##*/build-}" arch="${arch%.log}"
    mkdir -p "$in/apks/$arch" "$in/packages/$arch"
    # melange logs every package it installs into the build environment.
    sed 's/\x1b\[[0-9;]*m//g' "$log" | sed -n 's/.* INFO installing \([^ ]*\) (\([^)]*\)).*/\1 \2/p' \
        | sort -u > "$in/build-packages.$arch.txt"
    [ -s "$in/build-packages.$arch.txt" ] || { echo "inputs.sh: no packages in $log" >&2; exit 1; }
    sed "s#\(.*\) \(.*\)#https://packages.wolfi.dev/os/$arch/\1-\2.apk#" "$in/build-packages.$arch.txt" \
        | xargs -P 8 -I{} sh -c 'curl -fsSL --connect-timeout 20 --retry 5 --retry-all-errors -o "$1/${2##*/}" "$2"' sh "$in/apks/$arch" {}
    cp "$OUT/packages/$arch"/{trivy-*.apk,APKINDEX.tar.gz} "$in/packages/$arch/"
done

version="$(sed -n 's/^  version: "\(.*\)"$/\1/p' image/trivy.yaml)"
commit="$(sed -n 's/^  commit: //p' image/trivy.yaml)"
git clone -q --bare --depth 1 --branch "v$version" https://github.com/aquasecurity/trivy.git "$in/trivy.git"
git -C "$in/trivy.git" cat-file -e "$commit^{commit}"
tar -C "$in" -czf "$in/trivy.git.tar.gz" trivy.git
rm -rf "$in/trivy.git"

# One module cache for all architectures.
for modules in "$OUT"/gomod.*.tar.gz; do tar -C "$in" -xzf "$modules"; done
tar -C "$in" -czf "$in/gomod.tar.gz" gomod
rm -rf "$in/gomod"

cp "$OUT"/melange-*.rsa.pub "$in/"
cat "$OUT"/SHA256SUMS.* > "$in/SHA256SUMS.apks"
(cd "$in" && find . -type f ! -path ./SHA256SUMS -printf '%P\0' | sort -z | xargs -0 sha256sum > SHA256SUMS)
du -sh "$in"
