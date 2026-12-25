#!/usr/bin/env bash
# Build the fam-a state harness of RE-008-fam-a-order-decoders with its second JSON band into DIR (v0 symbols, so the
# same build gives labels); prints DIR/x86_64-unknown-linux-gnu/release/deps. This packet adds no harness of its own.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
JOBS=${CARGO_BUILD_JOBS:-1} exec bash "$here/../RE-008-fam-a-order-decoders/build.sh" second "$1"
