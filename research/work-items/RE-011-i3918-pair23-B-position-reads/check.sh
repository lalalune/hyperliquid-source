#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
evm=${1:-src/evm}
: "${CARGO_TARGET_DIR:?set an empty isolated CARGO_TARGET_DIR}"
export CARGO_BUILD_JOBS=1
echo 'RE-011 #3918 Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
rustc +1.95.0 -Vv
(cd "$evm" && sha256sum Cargo.lock src/{precompiles,system,core_writer_gate}.rs && {
    if [[ -f src/precompiles/position.rs ]]; then sha256sum src/precompiles/position.rs; fi
})
status=0
for profile in debug release; do
    echo "evm profile=$profile"
    options=()
    if [[ $profile == release ]]; then options=(--release); fi
    cargo +1.95.0 build --locked --offline --quiet --manifest-path "$evm/Cargo.toml" "${options[@]}"
    lib=$CARGO_TARGET_DIR/$profile
    rustc +1.95.0 --edition=2021 "$p/defaults.rs" -L "dependency=$lib/deps" \
        --extern "evm=$lib/libevm.rlib" -o "$lib/defaults"
    "$lib/defaults" || status=$?
done
exit "$status"
