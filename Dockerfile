# syntax=docker/dockerfile:1
# Adds the databases to the Wolfi image that image/build.sh makes. That image is
# the build context "base", so use image/build.sh load to build locally.

# ---- DB download stage (arch-independent output) ----
FROM base AS db
# CI pins these to the exact versions it fingerprinted; a change busts the cache.
# Defaults (latest, unverified) are for local builds.
ARG TRIVY_DB_REPO=ghcr.io/aquasecurity/trivy-db:2
ARG TRIVY_JAVA_DB_REPO=ghcr.io/aquasecurity/trivy-java-db:1
ARG TRIVY_CHECKS_REPO=ghcr.io/aquasecurity/trivy-checks:2
ARG GRYPE_DB_URL=
ENV GRYPE_DB_CACHE_DIR=/opt/scanners/grype
RUN trivy image --cache-dir /opt/scanners/trivy --download-db-only --no-progress \
      --db-repository "$TRIVY_DB_REPO" \
 && trivy image --cache-dir /opt/scanners/trivy --download-java-db-only --no-progress \
      --java-db-repository "$TRIVY_JAVA_DB_REPO" \
 # No download-only flag for checks: a config scan of an empty dir fetches them.
 # It falls back to embedded checks on failure, so verify the bundle landed.
 && mkdir /tmp/empty \
 && trivy config --cache-dir /opt/scanners/trivy --checks-bundle-repository "$TRIVY_CHECKS_REPO" /tmp/empty \
 && test -d /opt/scanners/trivy/policy/content \
 && rm -rf /opt/scanners/trivy/fanal \
 # Pin DownloadedAt to UpdatedAt so an unchanged DB gives an identical layer
 && sed -i -E 's/("UpdatedAt":"([^"]*)".*"DownloadedAt":")[^"]*/\1\2/' \
      /opt/scanners/trivy/db/metadata.json /opt/scanners/trivy/java-db/metadata.json \
 && if [ -n "$GRYPE_DB_URL" ]; then grype db import "$GRYPE_DB_URL"; else grype db update; fi \
 && grype db status \
 && rm -f /opt/scanners/grype/6/last_update_check \
 # CI jobs may run as any UID; Trivy writes its scan cache under the cache dir.
 # Done here (not in the final stage) so it doesn't duplicate the DB layers.
 && chmod -R a+rwX /opt/scanners

# ---- slim: tools + Trivy vuln DB + Grype DB (no Java DB) ----
FROM base AS slim
RUN mkdir -p -m 0777 /opt/scanners/trivy
COPY --from=db /opt/scanners/trivy/db /opt/scanners/trivy/db
COPY --from=db /opt/scanners/grype /opt/scanners/grype
COPY --from=db /opt/scanners/trivy/policy /opt/scanners/trivy/policy

ENV TRIVY_CACHE_DIR=/opt/scanners/trivy \
    TRIVY_SKIP_DB_UPDATE=true \
    TRIVY_SKIP_JAVA_DB_UPDATE=true \
    TRIVY_SKIP_CHECK_UPDATE=true \
    TRIVY_NO_PROGRESS=true \
    GRYPE_DB_CACHE_DIR=/opt/scanners/grype \
    GRYPE_DB_AUTO_UPDATE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false

ARG TRIVY_VERSION=
ARG GRYPE_VERSION=
ARG SYFT_VERSION=
LABEL org.opencontainers.image.title="scanners" \
      org.opencontainers.image.description="Trivy, Grype and Syft on Wolfi, with pre-baked vulnerability databases" \
      org.opencontainers.image.source="https://github.com/Jaturu/scanners-wolfi" \
      io.scanners.trivy-version="${TRIVY_VERSION}" \
      io.scanners.grype-version="${GRYPE_VERSION}" \
      io.scanners.syft-version="${SYFT_VERSION}"

WORKDIR /work
CMD ["bash"]

# ---- full: slim + Trivy Java DB ----
FROM slim AS full
COPY --from=db /opt/scanners/trivy/java-db /opt/scanners/trivy/java-db
