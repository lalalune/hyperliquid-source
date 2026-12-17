set -euo pipefail
d=$(dirname "$0")
w=work/i3919/serial-collection
mkdir -p "$w"
t=artifacts/node/115/hl-node
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum "$t" src/exchange/{Cargo.lock,Cargo.toml,src/funding_settlement.rs} src/node115-funding-settlement-user/lib.rs "$d"/{collect.py,ledger.rs,../serial-transfer/trace.py,../settlement.py,../root-growth/growth.py} tools/{x86_115,bole_rate115}.py
readelf -wf "$t" | grep -E 'pc=000000000(2bdf8f0|44770f0|3c6d940|3d9cb20|3ebf5a0|3914040|35c3610|4203d00|4206f70|3d6fbe0)\.\.'
for pair in 3ebf61e:3ebf64a 35c362d:35c369d 3d9cc89:3d9cca2 3d9cce2:3d9cd22 4477457:4477466 44776ea:4477702 2bdfe9e:2bdfeaf; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$d/collect.py" | tee "$w/log"
grep '^[0-9]' "$w/log" > "$w/target"
test "$(wc -l < "$w/target")" = 290
for profile in dev release; do
    build=work/i3919/build
    cargo build --profile "$profile" --offline --locked --manifest-path src/exchange/Cargo.toml --target-dir "$build" -j3
    lib=$build/debug
    opt=0
    if [ "$profile" = release ]; then lib=$build/release; opt=3; fi
    rustc --edition=2021 -Copt-level=$opt -Coverflow-checks=yes --extern exchange="$lib/libexchange.rlib" -L dependency="$lib/deps" "$d/ledger.rs" -o "$w/check"
    "$w/check" >"$w/$profile"
    cmp "$w/target" "$w/$profile"
done
sha256sum "$w"/{target,dev,release}
