# Self-hosted server image for this fork (classic layout: run `hbbs ...` / `hbbr ...`
# as the container command). Debian-slim instead of FROM scratch: the workspace has
# OpenSSL and other C dependencies, and a glibc build on the CI runner avoids the
# musl cross-toolchain entirely.
#
# Layout follows the deployment convention of this fork's users: keys (id_ed25519*)
# and db_v2.sqlite3 live in /data, which is meant to be a mounted volume.
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY hbbs /usr/bin/hbbs
COPY hbbr /usr/bin/hbbr

WORKDIR /data
VOLUME /data

EXPOSE 21115 21116 21116/udp 21117 21118 21119
