set -euo pipefail
d=$(dirname "$0")
w=work/margin-residual
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/{Cargo.lock,tests/funding.rs,src/{margin_acceptance,funding_settlement,begin_block}.rs} "$d"/{compare.rs,probe.py,../settlement.py,../verify.py,../dex-interruption/probe.py} tools/x86_115.py
python3 -B "$d/probe.py" |tee "$w/trace"
for seed in 0 1 2 3; do sed -n 's/^target //p' "$w/trace"; done >"$w/ref"
test "$(wc -l <"$w/ref")" = 12
{ echo '#![allow(unused_imports)]'; sed '/^#\[test\]/,$d' src/exchange/tests/funding.rs; cat "$d/compare.rs"; } >"$w/main.rs"
for mode in debug release; do
 flags=()
 opt=0
 if [ "$mode" = release ]; then flags=(--release); opt=3; fi
 args=(--offline --locked --manifest-path src/exchange/Cargo.toml "${flags[@]}")
 cargo build "${args[@]}"
 lib=src/exchange/target/$mode
 rustc --edition 2021 -Copt-level="$opt" -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$w/main.rs" -o "$w/check"
 "$w/check" |tee "$w/$mode"
 if [ "${1:-}" = before ]; then
    test "$(paste "$w/ref" "$w/$mode"|awk -F '\t' '$1!=$2 {n++}END{print n}')" = 6
 else
    cmp "$w/ref" "$w/$mode"
    cargo test "${args[@]}" --test margin_acceptance --test funding --test funding_settlement --test compact_funding -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
 fi
done
sha256sum "$w"/{ref,debug,release}
if [ "${1:-}" = before ]; then exit; fi
for pair in 2bdfe9e:2bdfea4 4203fdc:420401d 44832dc:44832f9 44833fd:4483402 447e3e0:447e41f; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
python3 -B "$d/../residual-leverage/probe.py"
