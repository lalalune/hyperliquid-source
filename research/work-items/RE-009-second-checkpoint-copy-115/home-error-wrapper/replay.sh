set -eu
p=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/home3910.XXXXXX)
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
