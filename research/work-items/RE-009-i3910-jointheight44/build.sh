#!/usr/bin/env bash
# Run from checkout root. Fresh private output. Only Rust compilation and static inspection.
set -euo pipefail
here=$(dirname "$0")
p=research/work-items/RE-009-i3910
d="$PWD/work/jointheight44-${1:-a}"
mkdir -p work
mkdir "$d"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS JEMALLOC_OVERRIDE
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
python3 -B "$p-load-reference/restore_inputs.py" "$d"
python3 -B "$p-load-reference/scan_inputs.py" "$d/stage"
python3 -B "$p-save-reference/inputs.py" "$d"
crate="$d/stage/work/scan"
python3 -B "$p-save-followup/retain.py" "$crate/db/src/db_home.rs"
profile="${2:-joint}"
flags=()
case "$profile" in
    joint) flags=(-Cllvm-args=-import-instr-limit=190 -Cllvm-args=-import-instr-evolution-factor=0.45
                  -Cllvm-args=-funcspec-min-codesize-savings=0 -Cllvm-args=-funcspec-min-latency-savings=0
                  -Cllvm-args=-funcspec-min-function-size=250) ;;
    plain) ;;
    *) echo 'profile must be joint or plain' >&2; exit 2 ;;
esac
python3 -B "$here/stage.py" "$crate" "$profile"
if [[ "$profile" == joint ]]; then (cd "$crate" && sha256sum base/src/build_mode.rs); fi
cmp "$p-save-reference/Scan.lock" "$crate/Cargo.lock"
(cd "$crate" && sha256sum Cargo.toml Cargo.lock db/src/db_home.rs paths.rs)
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$crate/Cargo.toml" \
  --config 'profile.release.package.checkpoint-scan.codegen-units=12' \
  --bin checkpoint-scan -- --cfg driver --check-cfg 'cfg(driver)' \
  -Ccodegen-units=8 "${flags[@]}" -Csave-temps "-Clink-arg=-Wl,-Map=$d/link.map"
python3 -B "$here/link_inputs.py" "$d/link" "$CARGO_TARGET_DIR/release/checkpoint-scan" "$d/link.map"
sha256sum "$d/link/probe"
