#!/usr/bin/env bash
# Rebuilds the Trivy apk of a release and compares it with the published one.
# See docs/rebuilding.md. Run it from the repository root, at the release's git tag:
#   image/rebuild.sh source <SHA256SUMS>    from source
#   image/rebuild.sh offline <inputs dir>   without network, from the inputs archive
set -euo pipefail

[ $# = 2 ] || { sed -n '2,5p' "$0" >&2; exit 2; }
mode="$1" from="$(realpath "$2")"
mkdir -p image/out
OUT="$(mktemp -d image/out/rebuild.XXXXXX)"
export OUT

case "$(uname -m)" in x86_64|amd64) arch=x86_64 ;; aarch64|arm64) arch=aarch64 ;;
    *) echo "rebuild.sh: unsupported architecture $(uname -m)" >&2; exit 1 ;; esac
case "$mode" in
    source) sums="$from" ;;
    offline)
        (cd "$from" && sha256sum -c --quiet SHA256SUMS)
        export INPUTS="$from"
        sums="$from/SHA256SUMS.apks" ;;
    *) sed -n '2,5p' "$0" >&2; exit 2 ;;
esac

image/build.sh apk "$arch"
read -r rebuilt entry < <(grep ':data$' "$OUT/SHA256SUMS.$arch")
published="$(awk -v e="$entry" '$2 == e {print $1}' "$sums")"
if [ "$published" = "$rebuilt" ]; then echo "MATCH $entry $rebuilt"; exit 0; fi
echo "DIFFERENT $entry: published ${published:-nothing}, rebuilt $rebuilt" >&2
exit 1
