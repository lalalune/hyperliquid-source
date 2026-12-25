#!/bin/bash
# Offline ThinLTO builds of harness/.
# usage: SOURCES=DIR build.sh OUT NAME:UNITS[:FEATURES] ...
# UNITS is a number, or "unset" for a profile without codegen-units. FEATURES is a comma
# separated list that replaces the default features. SOURCES is made by sources.py of
# RE-002-i11391-dependency-unit-order. Each build goes to a fresh OUT/<name>.
# HARNESS=harness-k256-0.13.3 takes the other k256 release. CONFIG adds one cargo --config value.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd); shift
src=$(cd "$SOURCES" && pwd); export CARGO_HOME=$out/cargo-home CARGO_INCREMENTAL=0
unset CARGO_PROFILE_RELEASE_CODEGEN_UNITS
rustc +1.95.0 -V
for t in "$@"; do
    IFS=: read -r name units features <<<"$t:"
    if [ -e "$out/$name" ]; then echo "refusing to reuse $out/$name"; exit 1; fi
    args=(); vars=()
    case "$t" in *:*:*) args=(--no-default-features --features "${features%:}");; esac
    [ -z "${CONFIG:-}" ] || args+=(--config "$CONFIG")
    [ "$units" = unset ] || vars=("CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units")
    env "${vars[@]}" CARGO_TARGET_DIR="$out/$name" RUSTFLAGS="-C save-temps" \
        cargo +1.95.0 build -v -j "${JOBS:-4}" --release --offline --locked --manifest-path "$here/${HARNESS:-harness}/Cargo.toml" "${args[@]}" \
        --config 'source.crates-io.replace-with="local"' --config "source.local.directory=\"$src\"" >"$out/$name.log" 2>&1 || { tail -20 "$out/$name.log"; exit 1; }
    echo "$name: $(grep -c 'Running.*bin/rustc ' "$out/$name.log") rustc calls, $(grep -c 'codegen-units=' "$out/$name.log" || true) with codegen-units; $(tail -1 "$out/$name.log")"
    rm -f "$out/$name"/release/deps/*.bc
done
