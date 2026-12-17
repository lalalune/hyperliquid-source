set -euo pipefail
d=$(dirname "$0")
w=work/protected-secondary
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/{Cargo.lock,tests/margin_acceptance.rs,src/{margin_acceptance,funding_settlement,begin_block}.rs} src/node115-leverage-aggregate/lib.rs "$d"/{probe.py,../{protected-block,protected-size}/{probe.py,compare.rs},../settlement.py,../verify.py} tools/x86_115.py
for kind in size block; do
 parent="$d/../protected-$kind"
 probe="$d/probe.py"
 n=32
 if [ "$kind" = block ]; then probe="$parent/probe.py"; n=16; fi
 python3 -B "$probe" |tee "$w/trace"
 sed -n 's/^input //p' "$w/trace" >"$w/in"
 sed -n 's/^target //p' "$w/trace" >"$w/ref"
 test "$(wc -l <"$w/ref")" = "$n"
 {
  head -1 "$parent/compare.rs"
  sed -e "1d" -e "/^#\[test\]/,\$d" -e "/^const ORDINARY/d" src/exchange/tests/margin_acceptance.rs
  if [ "$kind" = size ]; then
    sed -e '1d;s/size, total\]: \[i64; 4/size, total, old, agg]: [i64; 6/;s/aggregate: 1000/aggregate: agg as u64/;s/leverage: 7/leverage: old as u32/;s/ch.margin.leverage_index/ch.funding.leverage_users/g' "$parent/compare.rs"
  else
    sed -e '1d;/^        ch.margin$/,/secondary.clone());/d;s/ch.margin.leverage_index/ch.funding.leverage_users/g' "$parent/compare.rs"
  fi
 } >"$w/$kind.rs"
 sha256sum "$w/$kind.rs"
 for mode in debug release; do
  flags=()
  opt=0
  if [ "$mode" = release ]; then flags=(--release); opt=3; fi
  args=(--offline --locked --manifest-path src/exchange/Cargo.toml "${flags[@]}")
  cargo build "${args[@]}"
  lib=src/exchange/target/$mode
  rustc --edition 2021 -A unused-imports -Copt-level="$opt" -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$w/$kind.rs" -o "$w/check"
  "$w/check" <"$w/in" |tee "$w/$mode"
  if [ "${1:-}" = before ]; then
    failures=12
    if [ "$kind" = block ]; then failures=10; fi
    test "$(paste "$w/ref" "$w/$mode"|awk -F '\t' '$1!=$2 {n++}END{print n}')" = "$failures"
  else
    cmp "$w/ref" "$w/$mode"
    if [ "$kind" = block ]; then
     cargo test "${args[@]}" --test margin_acceptance --test funding --test funding_settlement --test compact_funding -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
    fi
  fi
 done
 sha256sum "$w"/{ref,debug,release}
done
if [ "${1:-}" = before ]; then exit 0; fi
for pair in 447e3ed:447e41f 4201c7a:4201cd6 44831a0:44831f5 44832e6:44832f4 44833fd:448341b 4203fe1:420401d; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
