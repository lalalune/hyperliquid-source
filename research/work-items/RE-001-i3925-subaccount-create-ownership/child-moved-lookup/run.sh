set -euo pipefail
q=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for src in "$q/../settings-index-growth/index.rs" "$q/../child-index96/row.rs"; do
    for i in 1 2; do
        rustc +1.95.0 --edition=2021 -O "$src" -o "$t/$(basename "$src")$i"
    done
    cmp "$t/$(basename "$src")"{1,2}
    sha256sum "$t/$(basename "$src")1" | cut -d' ' -f1
done
python3 -B "$q/readback.py" "$t/index.rs1" "$t/row.rs1"
for r in 26fe6d0:26fe80c; do
    objdump -dMintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
