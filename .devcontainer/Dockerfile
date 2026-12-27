FROM --platform=linux/amd64 ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git git-lfs python3 python3-venv ripgrep gnupg llvm binutils \
    build-essential pkg-config libssl-dev xz-utils && rm -rf /var/lib/apt/lists/*
# Pinned REA runtime: keep in sync with .nvmrc, config/rea.json
# preferred_node and the package.json engines range. Installing under
# /usr/local puts node and its sibling npm where tools/rea.py looks
# (/usr/local/bin/node, npm beside it) so `make rea-install` works in
# the devcontainer without a separate nvm/Node install.
ARG NODE_VERSION=24.22.1
RUN cd /tmp \
    && curl --proto '=https' --tlsv1.2 -fsSLO \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
    && curl --proto '=https' --tlsv1.2 -fsSLO \
        "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt" \
    && grep " node-v${NODE_VERSION}-linux-x64.tar.xz\$" SHASUMS256.txt \
        | sha256sum -c - \
    && tar -xJf "node-v${NODE_VERSION}-linux-x64.tar.xz" \
        -C /usr/local --strip-components=1 \
    && rm "node-v${NODE_VERSION}-linux-x64.tar.xz" SHASUMS256.txt \
    && test "$(node --version)" = "v${NODE_VERSION}" \
    && test -x /usr/local/bin/npm
# Run as the image's non-root ubuntu user (uid 1000), not root. On a Linux
# host the bind-mounted workspace keeps the host uid, so root's postCreate
# ./scripts/setup.sh dies in git with "detected dubious ownership" and any
# files it does create (.venv, node_modules, target/) land root-owned on the
# host. devcontainer.json sets remoteUser to ubuntu, and the devcontainer
# tooling remaps that user's uid/gid to the host user's on Linux
# (updateRemoteUserUID, on by default) and re-owns the home directory, so
# the Rust homes live under /home/ubuntu rather than root-owned /opt.
ENV HOME=/home/ubuntu RUSTUP_HOME=/home/ubuntu/.rustup CARGO_HOME=/home/ubuntu/.cargo
ENV PATH="/home/ubuntu/.cargo/bin:${PATH}"
USER ubuntu
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup.sh \
    && sh /tmp/rustup.sh -y --profile minimal --default-toolchain 1.94.1 \
    && rustup toolchain install 1.95.0 --profile minimal \
    && rm /tmp/rustup.sh
