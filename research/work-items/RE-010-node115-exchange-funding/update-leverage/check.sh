set -euo pipefail
p=$(dirname "$0")
w=work/update-leverage
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/tests/compact_funding.rs src/exchange/{Cargo.lock,src/funding_settlement.rs} src/node115-funding-settlement-user/lib.rs "$p"/{probe.py,compare.rs,../settlement.py,../update-settlement/probe.py} tools/x86_115.py
python3 -B "$p/probe.py" | tee "$w/probe"
sed -n 's/^input //p' "$w/probe" >"$w/input"
sed -n 's/^target //p' "$w/probe" >"$w/target"
test "$(wc -l <"$w/target")" = 32
for mode in debug release; do
    flags=()
    opt=0
    if [ "$mode" = release ]; then flags=(--release); opt=3; fi
    args=(--locked --offline --manifest-path src/exchange/Cargo.toml "${flags[@]}")
    cargo build "${args[@]}" 2>"$w/$mode.build"
    lib=src/exchange/target/$mode
    rustc --cfg baseline --edition 2021 -Copt-level="$opt" -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" <"$w/input" >"$w/$mode.base"
    diff -U0 "$w/target" "$w/$mode.base" | sed -n "3,6p" || test "${PIPESTATUS[0]}" = 1
    test "$(paste "$w/target" "$w/$mode.base" | awk -F "\t" '$1 != $2 {n++} END {print n}')" = 32
    rustc --edition 2021 -Copt-level="$opt" -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" <"$w/input" >"$w/$mode.rows"
    cmp "$w/target" "$w/$mode.rows"
    cargo test "${args[@]}" --test funding --test funding_settlement --test compact_funding 2>"$w/$mode.tests" -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
done
sha256sum "$w"/{target,debug.base,release.base,debug.rows,release.rows}
for pair in 3cd9429:3cd944d 3cd94b4:3cd9528 4203fdc:420401d 44832dc:44832f9 44833fd:4483402; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
