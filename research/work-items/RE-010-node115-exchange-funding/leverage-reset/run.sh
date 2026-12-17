set -euo pipefail
d=$(dirname "$0")
w=work/i3919/leverage-reset
mkdir -p "$w"
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum "$t" src/node115-leverage-aggregate/lib.rs src/exchange/{Cargo.lock,Cargo.toml,src/funding_settlement.rs} src/node115-funding-{rate,read-reset,settlement-user}/lib.rs "$d"/../{paired-ledgers/check,tree-distribution/probe,read-frontier/probe}.py "$d"/../../RE-010-node115-exchange-transitions/periodic.py tools/funding_rate115.py "$d"/{fault.py,stale.rs,../payment-reset/join.py,../serial-transfer/trace.py,../settlement.py,../root-growth/growth.py} tools/{x86_115,bole_rate115}.py
readelf -wf "$t" | grep -E 'pc=000000000(2bdf8f0|4205370|4551d60|2dc13a0|24bb830|24dc9b0|44770f0|3c6d940|3d9cb20|3ebf5a0|3914040|35c3610|4203d00|4206f70|3d6fbe0|44831a0)\.\.'
readelf -rW "$t" | grep -E '^000000000(64e78a8|64df4a0|64e7898|64df830|64df620) '
for pair in 2bdfda9:2bdfdc7 391419a:391419f 44776ea:4477702 4203fdc:4203fe1 4204004:420401d 44832dc:4483301 44833d6:44833d9 44833fd:44833ff 2bdfeaf:2bdfec9 2bdffa4:2bdffaf; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$d/fault.py" | tee "$w/log"
grep '^[-0-9]' "$w/log" > "$w/target"
test "$(wc -l < "$w/target")" = 24
for profile in dev release; do
    build=work/i3919/build
    cargo build --profile "$profile" --offline --locked --manifest-path src/exchange/Cargo.toml --target-dir "$build" -j3
    lib=$build/debug
    opt=0
    if [ "$profile" = release ]; then lib=$build/release; opt=3; fi
    rustc --edition=2021 -Copt-level=$opt -Coverflow-checks=yes --extern exchange="$lib/libexchange.rlib" -L dependency="$lib/deps" "$d/stale.rs" -o "$w/check"
    "$w/check" >"$w/$profile"
    cmp "$w/target" "$w/$profile"
done
sha256sum "$w"/{target,dev,release}
cargo test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/i3919/build --test funding --test funding_settlement | sed -n '/^test result/s/; finished.*//p'
