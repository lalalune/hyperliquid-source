set -eu
d=$(dirname "$0")
h=research/work-items/RE-009-i3923-bridge-message-token-fold-115/harness
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
sha256sum artifacts/node/115/hl-node "$h"/{Cargo.toml,Cargo.lock,probe.rs} tools/{elf_index,fde_extents}.py "$h/../verify.py"
sha256sum "$d/../invalidation-token-dispatch/dispatch.py"
mkdir -p work
w=$(mktemp -d work/bridge-eh.XXXXXX)
echo "$w" >&2
for n in 1 2; do
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$h/Cargo.toml" --target-dir "$w/$n" --lib -- -Csave-temps -Csymbol-mangling-version=v0
done
PYTHONPATH=tools python3 -B "$d/place.py" "$w/1" "$w/2"
