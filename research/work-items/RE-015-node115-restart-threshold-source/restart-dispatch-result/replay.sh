set -euo pipefail
p=$(dirname "$0")
w=work/i3927dec/result
mkdir -p "$w"
b=artifacts/node/115/hl-node
src=src/node115-restart-delay/comparison/dispatch.rs
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$src" "$p"/{trace.rs,check.py,replay.sh}
uname -sm
rustc -Vv
python3 -V
objdump --version | head -1
readelf -wF "$b" | grep -E 'pc=0*(2b3c9d0|5cf5100|5cf33b0)'
readelf -Wr "$b" | grep -E '^000000000(64e7718|64df4b0|64df6b8|64dfdb8|64dfdc8) ' | tee "$w/refs"
grep -E '64e7718 .*RELATIVE +5cf5100$' "$w/refs"
for r in '5cf5100 5cf5471' '2b3cb5a 2b3cc13' '2b3cc58 2b3cc82'; do
 set -- $r
 objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
done
for r in '94d870 94d880' '431a60 431a81'; do
 set -- $r
 objdump -s --start-address=0x"$1" --stop-address=0x"$2" "$b" | sed 's/ *$//'
done
for mode in dev opt; do
 flags=()
 if test "$mode" = opt; then flags=(-O); fi
 rustc --edition 2024 "${flags[@]}" --crate-type rlib "$src" -o "$w/libdispatch.rlib"
 rustc --edition 2024 "${flags[@]}" "$p/trace.rs" --extern dispatch="$w/libdispatch.rlib" -o "$w/$mode"
 sha256sum "$w/$mode"
done
python3 "$p/check.py" "$b" "$w"
