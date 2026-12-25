set -euo pipefail
d=$(dirname "$0")
t=$(mktemp -d -p work)
rustc +1.95.0 -V
objdump --version | head -1
for src in settings-index-growth/index settings-read/driver settings-write/write; do
    for i in 1 2; do
        rustc +1.95.0 --edition=2021 -O "$d/../$src.rs" -o "$t/${src##*/}$i"
    done
    cmp "$t/${src##*/}1" "$t/${src##*/}2"
    sha256sum "$t/${src##*/}1" | cut -d' ' -f1
done
python3 -B "$d/pair.py" "$t/index1" "$t/driver1" "$t/write1"
elf=artifacts/node/115/hl-node
for range in 285cbbe:285cc69 3c182b7:3c182fb 285cfab:285d01d; do
    objdump -dMintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$elf" | sed 's/[[:space:]]*$//'
done
