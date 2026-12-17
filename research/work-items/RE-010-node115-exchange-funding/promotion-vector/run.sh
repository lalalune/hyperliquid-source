set -euo pipefail
p=$(dirname "$0")
w=work/i3919/vector
t=artifacts/node/115/hl-node
mkdir -p "$w"
rustc -V
python3 -V
objdump --version | head -1
sha256sum "$t" "$p/rates.rs" tools/{bole_rate115,x86_115}.py
readelf -wf "$t" | grep -E 'pc=000000000(2dc13a0|23b9ba0|236bbf0)\.\.' > "$w/fde"
grep -q '236bbf0..000000000236be11' "$w/fde"
cat "$w/fde"
objdump -Mintel -d --start-address=0x236bbf0 --stop-address=0x236be11 "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
for mode in debug release; do
    flags=()
    if [[ $mode == release ]]; then flags=(-O); fi
    rustc --edition 2024 "${flags[@]}" "$p/rates.rs" -o "$w/check"
    "$w/check" > "$w/$mode.txt"
done
cmp "$w/debug.txt" "$w/release.txt"
echo 'fn main(){ std::hint::black_box(rates::collect_rates as *const ()); }' > "$w/driver.rs"
for i in a b; do
    d="$w/$i"
    mkdir -p "$d"
    rustc --edition 2024 -Adead_code --crate-type rlib -O -Cembed-bitcode=yes -Ccodegen-units=16 -Coverflow-checks=yes "$p/rates.rs" -o "$d/librates.rlib"
    rustc --edition 2024 -O -Clto=thin -Csave-temps -Coverflow-checks=yes --extern rates="$d/librates.rlib" "$w/driver.rs" -o "$d/probe"
    objdump -d --disassemble=collect_rates "$d/probe" | grep 'call.*SpecFromIterNested'
    o=$(nm -A -S "$d"/probe*rates*.o | awk -F: '/ T .*SpecFromIterNested/{print $1}')
    sym=$(nm -S "$o" | awk '/ T .*SpecFromIterNested/{print $4}')
    objcopy --dump-section ".text.$sym=$d/body" "$o" "$d/copy.o"
    wc -c "$d/body"
    sha256sum "$d/body"
done
cmp "$w/a/body" "$w/b/body"
python3 -B "$p/verify.py"
