set -euo pipefail
d=$(dirname "$0")
w=work/i3919/right-handoff
mkdir -p "$w"
t=artifacts/node/115/hl-node
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum "$t" src/exchange/{Cargo.lock,Cargo.toml,src/funding_settlement.rs} src/node115-funding-settlement-user/lib.rs "$d"/{right.py,../queue-order/order.py,../local-join/join.py,../queue-order/ledger.rs,../serial-transfer/trace.py,../settlement.py,../root-growth/growth.py} tools/{x86_115,bole_rate115}.py
readelf -wf "$t" | grep -E 'pc=000000000(371d950|2bdf8f0|44770f0|3c6d940|3d9cb20|3ebf5a0|3914040|35c3610|432bd30|436fbd0|2dc13a0|3b914c0|3b8b8c0|35c5190|4203d00|4206f70|3d6fbe0)\.\.'
for pair in 3b8b9c2:3b8b9d7 3b8bab0:3b8babc 371d950:371d9d9 371da35:371daad 3b8bb50:3b8bbc0 3ebf64a:3ebf6a3 3ebf719:3ebf733; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$d/right.py" | tee "$w/log"
grep '^[0-9]' "$w/log" > "$w/target"
test "$(wc -l < "$w/target")" = 96
snapshot=$w/snapshot
mkdir -p "$snapshot"
git archive fdae4d7086f554b109cbdcac4062e11330638516 src | tar -x -C "$snapshot"
manifest="$snapshot/src/exchange/Cargo.toml"
cargo metadata --offline --manifest-path "$manifest" --format-version 1 >/dev/null
sha256sum "$snapshot/src/exchange/Cargo.lock"
for profile in dev release; do
    build=work/i3919/build
    cargo build --profile "$profile" --offline --locked --manifest-path "$manifest" --target-dir "$build" -j3
    lib=$build/debug
    opt=0
    if [ "$profile" = release ]; then lib=$build/release; opt=3; fi
    rustc --edition=2021 -Copt-level=$opt -Coverflow-checks=yes --extern exchange="$lib/libexchange.rlib" -L dependency="$lib/deps" "$d/../queue-order/ledger.rs" -o "$w/check"
    sed "s/ :.*//" "$w/target" | "$w/check" >"$w/$profile"
    cmp "$w/target" "$w/$profile"
done
sha256sum "$w"/{target,dev,release}
