#!/usr/bin/env bash
# Static analysis only. Do not execute the archive or the inspection link.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
r=research/work-items
parent=$r/RE-009-i3910-writer-reference
archive=$r/RE-009-i3910-archive-cross
pair=$r/RE-009-i3910-archive-pair-drop
mkdir -p "$(dirname "${1:?pass a new output directory}")"
mkdir "$1"
w=$(cd "$1" && pwd)
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR
export PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export RUSTUP_TOOLCHAIN=1.95.0 RAYON_NUM_THREADS=1
rustc +1.95.0 -Vv
cargo +1.95.0 -V
ar --version | sed -n '1p'
b=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
"$b/rust-lld" -flavor gnu --version
sha256sum -c "$p/source-inputs.sha256"
if [[ -n "${ARCHIVE_DEPS:-}" ]]; then
    deps=$(cd "$ARCHIVE_DEPS" && pwd)
else
    deps="$w/support"
    # Same two offline dependency builds as the parent forwarder.
    test "$(grep -c '^while read -r name args;' "$archive/build.sh")" = 1
    bash -c "$(sed '/^while read -r name args;/,$d' "$archive/build.sh")" "$archive/build.sh" "$deps"
fi
if [[ -n "${PAIR_DEPS:-}" ]]; then
    TX=$(cd "$PAIR_DEPS" && pwd)
else
    cargo +1.95.0 build --offline --locked --release -j1 --target-dir "$w/target" --manifest-path "$pair/Cargo.toml"
    TX="$w/target/release/deps"
fi
export TX
(cd "$TX"; sha256sum lib{alloy_consensus,alloy_primitives,once_cell}-*.rlib)
bash "$parent/clock.sh" "$deps" "$w/clock" 16
export PROJECTION="$p/project.py"
python3 -B "$p/project.py" --prepare "$w/builder"
cases=(both)
if [[ "${CONTROLS:-0}" == 1 ]]; then cases+=(typed iterator batch); fi
for CASE in "${cases[@]}"; do
    export CASE
    echo "building $CASE"
    python3 -B "$w/builder/forward.py" "$deps" "$w/$CASE" "$w/clock" library 32 local
    (
        cd "$w/$CASE"
        sha256sum src/{probe,evm,projection}.rs
        printf 'ET_REL objects %s\n' "$(ls -1 objects/*.o |wc -l)"
        if [[ "$CASE" == both ]]; then
            # Keep every forwarder edge local where defined. External native
            # imports stay unresolved in this unexecuted diagnostic link.
            "$b/rust-lld" -flavor gnu --threads=1 -shared -Bsymbolic --gc-sections --no-relax \
                --emit-relocs -u route -o route.so objects/*.o
            sha256sum route.so
            objdump -d --disassemble=route route.so
        fi
    )
done
