set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
c=src/node115-restart-delay/comparison/context.rs
w=work/i3927dec/lookup
mkdir -p "$w"
echo "RE-012 #3927 Linux #115 bash $p/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c" "$p/replay.sh"
uname -sm
rustc -Vv
python3 -V
objdump --version | head -1
readelf -wF "$b" | grep -E 'pc=0*(2b3c9d0|5cf2b50|5cf3050)'
readelf -Wr "$b" | grep -E '^000000000(64e0848|64e0510|64df6b8|64e16c8|64e1090) ' | tee "$w/slots"
for r in '2b3c9ee 2b3ca0c' '2b3ca2f 2b3ca5c' '2b3cb2d 2b3cb44' '5cf2b50 5cf2c34' '5cf3050 5cf3087'; do
  set -- $r
  objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
done
for run in a b; do
  d=$w/$run
  mkdir -p "$d"
  rustc --edition 2024 -O -Clto=thin -Ccodegen-units=16 -Clink-arg=-Wl,--emit-relocs --out-dir "$d" "$c"
  "$d/context" > "$d/trace"
  sha256sum "$d"/{context,trace}
done
cmp "$w/a/context" "$w/b/context"
cmp "$w/a/trace" "$w/b/trace"
cat "$w/a/trace"
nm -S "$w/a/context" | grep 'ContextError.*Display' | tee "$w/symbol"
readelf -Wr "$w/a/context" > "$w/rel"
sha256sum "$p/check.py"
python3 "$p/check.py" "$w" "$b"
