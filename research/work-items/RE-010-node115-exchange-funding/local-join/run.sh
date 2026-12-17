set -euo pipefail
d=$(dirname "$0")
w=work/i3919/local-join
mkdir -p "$w"
t=artifacts/node/115/hl-node
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum "$t" src/exchange/{Cargo.lock,Cargo.toml,src/funding_settlement.rs} src/node115-funding-settlement-user/lib.rs "$d"/{join.py,ledger.rs,../serial-transfer/trace.py,../settlement.py,../root-growth/growth.py} tools/{x86_115,bole_rate115}.py
readelf -wf "$t" | grep -E 'pc=000000000(2bdf8f0|44770f0|3c6d940|3d9cb20|3ebf5a0|3914040|35c3610|3b914c0|3b8b8c0|35c5190|4203d00|4206f70|3d6fbe0)\.\.'
for pair in 3d9cba5:3d9cbbe 3ebf5d9:3ebf5e1 3ebf670:3ebf67e 3ebf6b0:3ebf6c3 3ebf726:3ebf72b 3b914cc:3b914dc 3b9150f:3b91514 3b8b9c2:3b8b9e8 3b8ba4b:3b8ba82 3b8bac2:3b8bad3 3b8bb09:3b8bb1e 3b8bc34:3b8bc79 35c51a5:35c51df 3ebf769:3ebf774 3d9ccef:3d9ccfe; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$d/join.py" | tee "$w/log"
grep '^[0-9]' "$w/log" > "$w/target"
test "$(wc -l < "$w/target")" = 84
snapshot=work/i3919/snapshot
mkdir -p "$snapshot"
git archive ed8ccd93bd64d4327bb4b40fe4b8294aca878fc9 src | tar -x -C "$snapshot"
manifest="$snapshot/src/exchange/Cargo.toml"
cargo metadata --offline --manifest-path "$manifest" --format-version 1 >/dev/null
sha256sum "$snapshot/src/exchange/Cargo.lock"
for profile in dev release; do
    build=work/i3919/build
    cargo build --profile "$profile" --offline --locked --manifest-path "$manifest" --target-dir "$build" -j3
    lib=$build/debug
    opt=0
    if [ "$profile" = release ]; then lib=$build/release; opt=3; fi
    rustc --edition=2021 -Copt-level=$opt -Coverflow-checks=yes --extern exchange="$lib/libexchange.rlib" -L dependency="$lib/deps" "$d/ledger.rs" -o "$w/check"
    sed "s/ :.*//" "$w/target" | "$w/check" >"$w/$profile"
    cmp "$w/target" "$w/$profile"
done
sha256sum "$w"/{target,dev,release}
