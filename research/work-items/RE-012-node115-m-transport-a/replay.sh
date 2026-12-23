set -euo pipefail
p=research/work-items/RE-012-node115-m-transport-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
w=$(mktemp -d work/m-transport-a.XXXXXXXX)
trap 'rm -rf "$w"' EXIT
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release -j2 \
    --manifest-path "$p/../RE-012-i3911-a-frame-send/Cargo.toml" --target-dir "$w/deps"
bash "$p/build.sh" "$w"
python3 -B "$p/check.py" "$w/out" > "$w/log"
diff -u "$p/offline.log" "$w/log"
grep -E '^FDE|^rejection' "$w/log"
