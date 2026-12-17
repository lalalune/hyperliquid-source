set -euo pipefail
p=$(dirname "$0")
w=work/update-settlement
mkdir -p "$w"
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum src/exchange/tests/compact_funding.rs src/exchange/{Cargo.lock,src/funding_settlement.rs} src/node115-funding-settlement-user/lib.rs "$p"/{probe.py,compare.rs,../settlement.py} tools/x86_115.py
python3 -B "$p/probe.py" | tee "$w/probe"
sed -n 's/^input //p' "$w/probe" >"$w/input"
sed -n 's/^target //p' "$w/probe" >"$w/target"
test "$(wc -l <"$w/target")" = 36
for mode in debug release; do
    flags=()
    opt=0
    if [ "$mode" = release ]; then flags=(--release); opt=3; fi
    args=(--locked --offline --manifest-path src/exchange/Cargo.toml "${flags[@]}")
    cargo build "${args[@]}" 2>"$w/$mode.build"
    lib=src/exchange/target/$mode
    rustc --edition 2021 -Copt-level="$opt" -L dependency="$lib/deps" --extern exchange="$lib/libexchange.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" <"$w/input" >"$w/$mode.rows"
    cmp "$w/target" "$w/$mode.rows"
    cargo test "${args[@]}" --test funding --test funding_settlement --test compact_funding 2>"$w/$mode.tests" -- --test-threads=1 | sed -E 's/finished in [0-9.]+s/finished/'
done
sha256sum "$w"/{target,debug.rows,release.rows}
for pair in 3cd9410:3cd9591 3cd2713:3cd2774 3cd2856:3cd286e 388e7c0:388e938 3708e80:3708f9c 3577d25:3577d43 391419a:391419f 42054ff:420550d 44776fd:4477702 4203d2e:4203d33 3cd25df:3cd2713 3db0ea0:3db10b8 390eca0:390ef6c 3cd286e:3cd2908 4203e61:4203eb1 4203fa1:4203fe1; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
