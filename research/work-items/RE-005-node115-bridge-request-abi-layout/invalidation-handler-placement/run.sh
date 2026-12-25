set -eu
d=$(dirname "$0")
h=research/work-items/RE-009-i3923-bridge-message-token-fold-115/harness
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
sha256sum artifacts/node/115/hl-node "$h"/{Cargo.toml,Cargo.lock,probe.rs} tools/{elf_index,fde_extents}.py "$h/../verify.py"
mkdir -p work
w=${BUILDS:-$(mktemp -d work/bridge-base.XXXXXX)}
if [ -z "${BUILDS:-}" ]; then
echo "$w" >&2
for n in 1 2; do
    cargo +1.95.0 rustc --release --offline --locked --manifest-path "$h/Cargo.toml" --target-dir "$w/$n" --lib -- -Csave-temps -Csymbol-mangling-version=v0
done
fi
parent="$d/../invalidation-base-callbacks"
sha256sum "$d/../invalidation-personality-link/link.py"
sha256sum -c "$parent/MANIFEST.sha256"
python3 -c 'import capstone; print("capstone", capstone.__version__)'
PYTHONPATH=tools python3 -B "$d/../invalidation-personality-link/link.py" "$w/1" "$w/2"
PYTHONPATH="$parent:tools" python3 -B "$d/handler.py" "$w/1" "$w/2"
