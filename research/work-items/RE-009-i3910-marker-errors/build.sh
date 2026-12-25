#!/usr/bin/env bash
# Linux x86-64. Offline. Neither node #115 nor this probe is run.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
parent=research/work-items/RE-009-i3910-db-markers
mkdir -p "$(dirname "${1:?fresh scratch directory}")"
mkdir "$1"
work=$(cd "$1" && pwd)
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
# Exactly the first six dependency builds of the checkpoint packet.
test "$(grep -c '^compile anyhow ' "$parent/build.sh")" = 1
bash -c "$(sed '/^compile anyhow /,$d' "$parent/build.sh")" "$parent/build.sh" "$PWD" "$work"
rustc +1.95.0 --print sysroot | while read -r sysroot; do
    "$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" -flavor gnu --version
done
cd "$packet"
deps="$work/deps"
flags=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes
       -L dependency="$deps" -Ccodegen-units=16)
for pkg in a b c; do
    "${flags[@]}" --crate-type=rlib --crate-name="$pkg" --extern rmp_serde="$deps/librmp_serde.rlib" \
        --extern rmp="$deps/librmp.rlib" unit.rs -o "$work/lib$pkg.rlib"
done
# The identical post-ThinLTO object list goes to LLD three times.
cat >"$work/links" <<'LINK'
#!/usr/bin/env bash
set -eu
cc "$@"
cc "$@" -Wl,--shuffle-sections=.rodata.*=-1 -o "$OUTPUT/reverse-data"
cc "$@" -Wl,--shuffle-sections=.text.*=19 -o "$OUTPUT/shuffle-code"
LINK
chmod u+x "$work/links"
export OUTPUT="$work"
"${flags[@]}" --crate-name=markers --extern a="$work/liba.rlib" --extern b="$work/libb.rlib" \
    --extern c="$work/libc.rlib" -L dependency="$work" -Clto=thin -Csave-temps \
    -Clinker="$work/links" -Clinker-flavor=gcc -Clink-arg=-Wl,--emit-relocs \
    -Clink-arg=-Wl,--threads=1 --out-dir "$work" app.rs
(cd "$work" && sha256sum markers reverse-data shuffle-code)
