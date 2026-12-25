set -eu
d=$(dirname "$0")
h=research/work-items/RE-009-i3923-bridge-message-token-fold-115/harness
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
sha256sum artifacts/node/115/hl-node "$h"/{Cargo.toml,Cargo.lock,probe.rs} tools/{elf_index,fde_extents}.py "$h/../verify.py"
probe=research/work-items/RE-011-node115-bridge-identity-batch-8/probe.rs
sha256sum "$probe"
sha256sum "$d"/../{invalidation-caller-frame/frame,invalidation-token-dispatch/dispatch,invalidation-drop-placement/place}.py
mkdir -p work
w=$(mktemp -d work/bridge-joint.XXXXXX)
if [ -z "${DEPS:-}" ]; then
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$h/Cargo.toml" --target-dir "$w/deps" --lib -- -Csave-temps -Csymbol-mangling-version=v0
    DEPS="$w/deps/release/deps"
fi
set -- "$DEPS"/libtikv_jemallocator-*.rlib
test "$#" -eq 1
for n in 1 2; do
    mkdir -p "$w/$n/release/deps"
    rustc +1.95.0 --emit=obj --edition=2021 --crate-name bridge_hashes_probe --crate-type cdylib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=2 -Clto=thin -Csave-temps -Csymbol-mangling-version=v0 --extern tikv_jemallocator="$1" -L dependency="$DEPS" --out-dir "$w/$n/release/deps" "$probe"
done
PYTHONPATH=tools python3 -B "$d/joint.py" "$w/1" "$w/2"
