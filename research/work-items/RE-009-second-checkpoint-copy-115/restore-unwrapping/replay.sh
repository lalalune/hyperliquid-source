set -eu
p=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/unwrap3910.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -Vv
readelf --version | head -1
python3 -V
for n in 1 2; do
    rustc --edition 2024 -O -C link-arg=-Wl,--emit-relocs "$p/probe.rs" -o "$tmp/probe"
    python3 -B "$p/compare.py" "$tmp/probe" >"$tmp/$n"
done
diff "$tmp/1" "$tmp/2"
cat "$tmp/1"
objdump -d -Mintel --start-address=0x1457040 --stop-address=0x1457049 artifacts/node/115/hl-node | sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
for pair in '4468379 4468388' '44684dc 44684f5' '446860a 4468619' '4468700 446870f' '446887c 44688a6' '44688e6 4468910' '4468950 446897a'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x"$1" --stop-address=0x"$2" artifacts/node/115/hl-node | sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
done
