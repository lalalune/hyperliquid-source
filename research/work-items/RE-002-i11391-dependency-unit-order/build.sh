#!/bin/bash
# Offline ThinLTO builds of harness/; only profile.release.codegen-units changes.
# EXTRA adds rustc flags and CARGO_PROFILE_RELEASE_* overrides the profile (variants.json).
# usage: SOURCES=DIR build.sh OUT UNITS...   (DIR from sources.py; each build goes to a fresh OUT/<units>)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd); shift
src=$(cd "$SOURCES" && pwd); export CARGO_HOME=$out/cargo-home
rustc +1.95.0 -V
for n in "$@"; do
    if [ -e "$out/$n" ]; then echo "refusing to reuse $out/$n"; exit 1; fi
    CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n CARGO_TARGET_DIR=$out/$n RUSTFLAGS="-C save-temps ${EXTRA:-}" \
        cargo +1.95.0 build -j "${JOBS:-4}" --release --offline --locked --manifest-path "$here/harness/Cargo.toml" \
        --config 'source.crates-io.replace-with="local"' --config "source.local.directory=\"$src\"" 2>&1 | tail -1
    rm -f "$out/$n"/release/deps/*.bc
done
