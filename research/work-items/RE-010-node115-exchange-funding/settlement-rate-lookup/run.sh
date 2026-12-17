set -euo pipefail
p=$(dirname "$0")
s=src/node115-funding-read-reset
w=work/i3919/lookup
t=artifacts/node/115/hl-node
mkdir -p "$w"
rustc -V
python3 -V
objdump --version | head -1
sha256sum "$t" "$s"/{Cargo.lock,lib.rs} tools/{bole_rate115,x86_115}.py "$p/lookup.rs"
readelf -wf "$t" | grep -E 'pc=000000000(4205370|4551d60|24c7360)\.\.' > "$w/fde"
cat "$w/fde"
for pair in 420549d:42054b3 4205517:4205607 4551d60:4551e81; do
    objdump -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//' | sed 's/[[:space:]]*$//'
done
for mode in debug release; do
    opt=()
    if [[ $mode == release ]]; then opt=(--release); fi
    cargo build --quiet --locked --offline "${opt[@]}" --manifest-path "$s/Cargo.toml" --target-dir "$w"
    rustc --edition 2024 -O "$p/lookup.rs" -L dependency="$w/$mode/deps" --extern node115_funding_read_reset="$w/$mode/libnode115_funding_read_reset.rlib" -o "$w/check"
    "$w/check" > "$w/$mode.txt"
done
cmp "$w/debug.txt" "$w/release.txt"
sha256sum "$w/release.txt"
sha256sum "$p/search.rs"
rustc --edition 2024 --crate-type lib -O -Coverflow-checks=yes --emit=obj "$p/search.rs" -o "$w/direct.o"
nm -S "$w/direct.o" | grep funding_search
echo 'fn main(){ std::hint::black_box(search::funding_search as *const ()); }' > "$w/driver.rs"
for i in a b; do
    d="$w/$i"
    mkdir -p "$d"
    rustc --edition 2024 --crate-type rlib -O -Cembed-bitcode=yes -Ccodegen-units=16 -Coverflow-checks=yes "$p/search.rs" -o "$d/libsearch.rlib"
    rustc --edition 2024 -O -Clto=thin -Csave-temps -Coverflow-checks=yes --extern search="$d/libsearch.rlib" "$w/driver.rs" -o "$d/probe"
    objdump -d --disassemble=funding_search "$d/probe" | grep 'jmp.*binary_search_by'
    o=$(nm -A -S "$d"/probe*search*.o | awk -F: '/ T .*binary_search_by/{print $1}')
    sym=$(nm -S "$o" | awk '/ T .*binary_search_by/{print $4}')
    nm -S "$o" | grep binary_search_by
    objcopy --dump-section ".text.$sym=$d/body" "$o" "$d/copy.o"
    sha256sum "$d/body"
done
cmp "$w/a/body" "$w/b/body"
python3 -B "$p/verify.py"
