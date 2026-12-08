#!/usr/bin/env bash
# Builds the parts of the image that are not databases. From the repository root:
#   image/build.sh apk <x86_64|aarch64>   the Trivy apk, a throwaway key and SHA256SUMS.<arch> in $OUT
#   image/build.sh lock <arch,...>        the apko lock file, with Wolfi's newest packages
#   image/build.sh base <arch,...>        the base image as an OCI layout in $OUT/base, from the lock file
#   image/build.sh versions               the tool versions in the lock file, as Docker build arguments
#   image/build.sh load                   all for this machine, with databases, as scanners:slim and scanners:full
# INPUTS=<dir> makes apk build offline from a release's inputs archive.
set -euo pipefail

# image/rebuild.sh reads APKO from here too.
MELANGE=cgr.dev/chainguard/melange@sha256:5bfe28fbe3770bdf4c9a953f670f6afa08fbb07f1597a70c255b765e97a60299
APKO=cgr.dev/chainguard/apko@sha256:627d5cb31ef831748e2ae3528a0d7760276f823a6efc4f31b3a4cb87223fee73
OUT="${OUT:-image/out}"
SOURCE=https://github.com/aquasecurity/trivy.git

melange() { docker run --rm --privileged ${INPUTS:+--network none} -v "$PWD/$OUT":/work -w /work "$MELANGE" "$@"; }
apko() { docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp --tmpfs /tmp:mode=1777 -v "$PWD/$OUT":/work -w /work "$APKO" "$@"; }
field() { sed -n "s/^  $1: \"\{0,1\}\([^\"]*\)\"\{0,1\}$/\1/p" image/trivy.yaml; }

# Points the recipe, git and Go at the inputs archive.
offline() {
    local arch="$1" name version
    rm -rf "${OUT:?}/repo"
    mkdir -p "$OUT/repo/$arch"
    while read -r name version; do
        cp "$INPUTS/apks/$arch/$name-$version.apk" "$OUT/repo/$arch/"
    done < "$INPUTS/build-packages.$arch.txt"
    (cd "$OUT" && ls "repo/$arch"/*.apk) | tr '\n' '\0' | xargs -0 docker run --rm -v "$PWD/$OUT":/work -w /work \
        "$MELANGE" index --arch "$arch" --signing-key "melange-$arch.rsa" -o "repo/$arch/APKINDEX.tar.gz"
    sed -i -e "s#https://packages.wolfi.dev/os/wolfi-signing.rsa.pub#/work/melange-$arch.rsa.pub#" \
        -e 's#- https://packages.wolfi.dev/os$#- /work/repo#' "$OUT/trivy.yaml"
    tar -xzf "$INPUTS/gomod.tar.gz" -C "$OUT/$CACHE"
    tar -xzf "$INPUTS/trivy.git.tar.gz" -C "$OUT/$CACHE"
    printf '[safe]\n\tdirectory = *\n[url "file:///var/cache/melange/trivy.git"]\n\tinsteadOf = %s\n' \
        "$SOURCE" > "$OUT/$CACHE/gitconfig"
    printf 'GIT_CONFIG_GLOBAL=/var/cache/melange/gitconfig\nGOPROXY=file:///var/cache/melange/gomod/cache/download\nGOSUMDB=off\n' \
        >> "$OUT/build.env"
}

# The data hash covers every file in the apk. The signature differs in each build.
sums() {
    local arch="$1" apk name
    name="trivy-$(field version)-r$(field epoch)"
    apk="$OUT/packages/$arch/$name.apk"
    {
        echo "$(sha256sum < "$apk" | cut -d' ' -f1)  $name.$arch.apk"
        echo "$(tar -xzOf "$apk" .PKGINFO 2>/dev/null | sed -n 's/^datahash = //p')  $name.$arch.apk:data"
    } | tee "$OUT/SHA256SUMS.$arch"
}

apk() {
    local arch="$1"
    # A fresh cache each time, so it ends up with exactly what this build downloaded.
    mkdir -p "$OUT/packages"
    CACHE="$(cd "$OUT" && mktemp -d cache.XXXXXX)"
    [ -f "$OUT/melange-$arch.rsa" ] || melange keygen "melange-$arch.rsa"
    cp image/trivy.yaml "$OUT/trivy.yaml"
    echo "GOMAXPROCS=${JOBS:-$(nproc)}" > "$OUT/build.env"
    [ -z "${INPUTS:-}" ] || offline "$arch"
    melange build trivy.yaml --arch "$arch" --signing-key "melange-$arch.rsa" \
        --out-dir packages --cache-dir "/work/$CACHE" --env-file build.env 2>&1 | tee "$OUT/build-$arch.log"
    # The module downloads are enough, Go unpacks them again.
    [ -n "${INPUTS:-}" ] || tar -C "$OUT/$CACHE" -czf "$OUT/gomod.$arch.tar.gz" gomod/cache/download
    sums "$arch"
}

lock() {
    local keys
    keys="$(cd "$OUT" && printf '    - /work/%s\n' melange-*.rsa.pub)"
    awk -v keys="$keys" '/@KEYS@/ { print keys; next } { print }' image/scanners.apko.yaml > "$OUT/scanners.apko.yaml"
    apko lock scanners.apko.yaml --arch "$1" --output scanners.lock.json
}

# index.json is the image index, so its sha256 is the digest of the base image.
base() {
    rm -rf "$OUT/base" "$OUT/sbom"
    mkdir -p "$OUT/base" "$OUT/sbom"
    apko build --lockfile scanners.lock.json --arch "$1" --sbom-path sbom scanners.apko.yaml scanners:base base
    echo "sha256:$(sha256sum < "$OUT/base/index.json" | cut -d' ' -f1)" | tee "$OUT/base.digest"
}

versions() {
    jq -r '.contents.packages | map({key: .name, value: (.version | sub("-r[0-9]+$"; ""))}) | from_entries
        | "TRIVY_VERSION=\(.trivy)\nGRYPE_VERSION=v\(.grype)\nSYFT_VERSION=v\(.syft)"' "$OUT/scanners.lock.json"
}

case "${1:-}" in
    apk) apk "${2:?arch}" ;;
    lock) lock "${2:?arch list}" ;;
    base) base "${2:?arch list}" ;;
    versions) versions ;;
    load)
        arch="$(uname -m)"
        apk "$arch"
        lock "$arch"
        base "$arch"
        mapfile -t args < <(versions | sed 's/^/--build-arg=/')
        for target in slim full; do
            docker buildx build --load "${args[@]}" --target "$target" -t "scanners:$target" \
                --build-context "base=oci-layout://$PWD/$OUT/base@$(jq -r '.manifests[0].digest' "$OUT/base/index.json")" .
        done ;;
    *) sed -n '2,9p' "$0" >&2; exit 2 ;;
esac
