# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Multi-stage Linux/amd64 source build for independent node #115 `hl-node` workspace.
# Zero proprietary binary downloads; offline Cargo build from repository sources.
# Toolchain matches node #115 `.comment` stamps: rustc 1.95.0, Ubuntu 24.04 runtime.

FROM --platform=linux/amd64 rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS builder

WORKDIR /build
COPY LICENSE ./
COPY src ./src

ENV CARGO_BUILD_JOBS=4
ENV CARGO_TARGET_DIR=/build/target

RUN cargo build \
    --offline \
    --locked \
    --release \
    --manifest-path src/hl-node/Cargo.toml \
    --bin hl-node \
    && src/hl-node/collect-notices.sh /build/notices

FROM --platform=linux/amd64 ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b AS runtime

# useradd also uses this epoch for its account-age field during reproducible builds.
ARG SOURCE_DATE_EPOCH
ARG USERNAME=hluser
ARG USER_UID=10000
ARG USER_GID=10000
ENV HL_DATA_DIR=/home/${USERNAME}/hl/data

RUN groupadd --gid "${USER_GID}" "${USERNAME}" \
    && useradd --uid "${USER_UID}" --gid "${USER_GID}" -m "${USERNAME}" \
    && mkdir -p "/home/${USERNAME}/hl/data" \
    && chown -R "${USERNAME}:${USERNAME}" "/home/${USERNAME}/hl"

COPY --from=builder /build/target/release/hl-node /usr/local/bin/hl-node
# Licence notices of the statically linked packages and the Rust standard library.
COPY --from=builder /build/notices /usr/share/doc/hl-node

USER "${USERNAME}"
WORKDIR "/home/${USERNAME}"
VOLUME ["${HL_DATA_DIR}"]

EXPOSE 3001 4000-4010

# hl-node, like node #115, has no SIGTERM handler, and PID 1 ignores a signal it
# does not handle. Stored state is valid after a kill, so stop without the wait.
STOPSIGNAL SIGKILL

# The base image has no HTTP client; bash can open the socket itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/3001 && printf 'GET /health HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q '\"status\":\"ok\"' <&3"]

# exec keeps hl-node as PID 1 while expanding the data dir for the chosen user.
ENTRYPOINT ["/bin/sh", "-c", "exec /usr/local/bin/hl-node \"$@\" --data-dir \"$HL_DATA_DIR\"", "hl-node"]
# Serves local state only. Peer networking is disabled in this build.
CMD ["--chain", "Testnet", "run-non-validator", "--replica-cmds-style", "recent-actions", "--serve-info", "--serve-evm-rpc", "--http-bind", "0.0.0.0:3001"]
