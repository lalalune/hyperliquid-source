set -euo pipefail
d=$(dirname "$0")
w=work/protected-size
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/{Cargo.lock,tests/margin_acceptance.rs,src/{margin_acceptance,funding_settlement,begin_block}.rs} "$d"/{compare.rs,probe.py,../settlement.py,../verify.py} tools/x86_115.py
python3 -B "$d/probe.py" |tee "$w/trace"
sed -n 's/^input //p' "$w/trace" >"$w/in"
sed -n 's/^target //p' "$w/trace" >"$w/ref"
test "$(wc -l <"$w/ref")" = 40
{ sed -n "1p" "$d/compare.rs"; sed -e "1d" -e "/^#\[test\]/,\$d" -e "/^const ORDINARY/d" src/exchange/tests/margin_acceptance.rs; tail -n +2 "$d/compare.rs"; } >"$w/main.rs"
for mode in debug release; do
 flags=()
 opt=0
 if [ "$mode" = release ]; then flags=(--release); opt=3; fi
 args=(--offline --locked --manifest-path src/exchange/Cargo.toml "${flags[@]}")
 cargo build "${args[@]}"
 lib=src/exchange/target/$mode
 rustc --edition 2021 -Copt-level="$opt" -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$w/main.rs" -o "$w/check"
 "$w/check" <"$w/in" |tee "$w/$mode"
 if [ "${1:-}" = before ]; then
    test "$(paste "$w/ref" "$w/$mode"|awk -F '\t' '$1!=$2 {n++}END{print n}')" = 20
 else
    cmp "$w/ref" "$w/$mode"
    cargo test "${args[@]}" --test margin_acceptance --test funding --test funding_settlement --test compact_funding -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
 fi
done
sha256sum "$w"/{ref,debug,release}
if [ "${1:-}" = before ]; then exit 0; fi
for pair in 447e3ed:447e41f 4201b38:4201b48 4201c0d:4201cd6 4206f70:4207104; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
# Empty compact totals with spare capacity. First insertion wraps to slot 4.
sed -e 's/\[total\], \[(100/[], [(100/' \
    -e 's/0x3f15db0, 0x44831a0/0x3f15db0, 0x454ccc0, 0x456d4a0, 0x44831a0/' \
    -e '/^source +=/i edit("ordinal+j","4+j")\nedit("ordinal%5,len(totals)","0,len(totals)")\nedit("cpu.real = {","cpu.real = {0x454ccc0,0x456d4a0,")' \
    -e '/^        assert chosen/i\        assert mem.read(CH+0x108,8)==1 and mem.read(TOTALS+64,8)==0' \
    -e '/^for at, old/,$d' "$d/probe.py" >"$w/empty.py"
PYTHONPATH="$d/.." python3 -B "$w/empty.py" | tee "$w/empty.trace"
sed -n 's/^target //p' "$w/empty.trace" >"$w/empty.ref"
test "$(wc -l <"$w/empty.ref")" = 40
sed 's/ch.funding.absolute_sizes.insert(0, total);/ch.funding.absolute_sizes.clear(); let _ = total;/' "$w/main.rs" >"$w/empty.rs"
for mode in debug release; do
 opt=0
 if [ "$mode" = release ]; then opt=3; fi
 lib=src/exchange/target/$mode
 rustc --edition 2021 -Copt-level="$opt" -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$w/empty.rs" -o "$w/check"
 "$w/check" <"$w/in" >"$w/empty.$mode"
 cmp "$w/empty.ref" "$w/empty.$mode"
done
sha256sum "$w"/empty.{ref,debug,release}
