set -euo pipefail
p=research/work-items/RE-001-i3925-subaccount-create-ownership
d=$p/reverse-reclaim
tmp=$(mktemp -d)
for item in reverse-insert reverse-readback reverse-growth; do
 (cd "$p/$item" && sha256sum -c MANIFEST.sha256)
done
bash "$p/reverse-growth/dump.sh" | cmp - "$p/reverse-growth/raw.txt"
objdump -s --start-address=0x454f80 --stop-address=0x454f90 artifacts/node/115/hl-node
rustc -V
for i in 1 2; do rustc --edition=2021 -O "$d/reclaim.rs" -o "$tmp/r$i"; done
cmp "$tmp/r1" "$tmp/r2"
sha256sum "$tmp/r1" | cut -d' ' -f1
python3 -B "$d/check.py" "$tmp/r1"
