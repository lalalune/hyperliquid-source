set -eu
d=$(dirname "$0")
h=research/work-items/RE-009-i3923-bridge-message-token-fold-115/harness
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
sha256sum artifacts/node/115/hl-node "$h"/{Cargo.toml,Cargo.lock,probe.rs} tools/{elf_index,fde_extents}.py "$h/../verify.py"
probe=research/work-items/RE-011-node115-bridge-identity-batch-8/probe.rs
sha256sum "$probe"
mkdir -p work
w=$(mktemp -d work/bridge-actions.XXXXXX)
sed 's|../../../../src/|../../src/|g' "$h/Cargo.toml" >"$w/Cargo.toml"
cp "$h/Cargo.lock" "$probe" "$w/"
for n in 1 2; do
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$w/Cargo.toml" --target-dir "$w/$n" --lib -- -Csave-temps -Csymbol-mangling-version=v0
done
PYTHONPATH=tools python3 -B "$d/actions.py" "$w/1" "$w/2"
