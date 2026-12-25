set -euo pipefail
q=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for src in "$q/reserve.rs" "$q/../child-index96/row.rs"; do
    for i in 1 2; do
        rustc +1.95.0 --edition=2021 -O "$src" -o "$t/$(basename "$src")$i"
    done
    cmp "$t/$(basename "$src")"{1,2}
    sha256sum "$t/$(basename "$src")1" | cut -d' ' -f1
done
python3 -B "$q/reserve.py" "$t/reserve.rs1" "$t/row.rs1"
for r in 26f6d0d:26f6d42 26f6e3e:26f6ea8 26f6f30:26f6f95 26f6fd6:26f6fee 231dc90:231dd79; do
    objdump -dMintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'
done
