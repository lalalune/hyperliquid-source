set -euo pipefail
d=$(dirname "$0")
w=work/protected-block
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/{Cargo.lock,tests/margin_acceptance.rs,src/{margin_acceptance,funding_settlement,begin_block}.rs} "$d"/{compare.rs,probe.py,../settlement.py,../verify.py} tools/x86_115.py
python3 -B "$d/probe.py" |tee "$w/trace"
sed -n 's/^input //p' "$w/trace" >"$w/in"
sed -n 's/^target //p' "$w/trace" >"$w/ref"
test "$(wc -l <"$w/ref")" = 16
{ sed -n "1p" "$d/compare.rs"; sed -e "1d" -e "/^#\[test\]/,\$d" -e "s/PerpSubmissionError, //" -e "/^const ORDINARY/d" src/exchange/tests/margin_acceptance.rs; tail -n +2 "$d/compare.rs"; } >"$w/main.rs"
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
    test "$(grep -c NewLeverageZero "$w/$mode")" = 4
    test "$(paste "$w/ref" "$w/$mode"|awk -F '\t' '$1!=$2 {n++}END{print n}')" = 4
 else
    cmp "$w/ref" "$w/$mode"
    cargo test "${args[@]}" --test margin_acceptance --test funding --test funding_settlement --test compact_funding -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
 fi
done
sha256sum "$w"/{ref,debug,release}
for pair in 447e3ed:447e41f 4201b38:4201b48 4201c0d:4201cd6 4203fe1:420401d 2bdfe9e:2bdfea4; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
