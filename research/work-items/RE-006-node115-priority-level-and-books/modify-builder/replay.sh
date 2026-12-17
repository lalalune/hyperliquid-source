#!/usr/bin/env bash
# From repository root with make fde-index and cached dependencies.
set -euo pipefail
p=$(dirname "$0")
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c - >&2
w=$(mktemp -d work/modify3915.XXXXXX)
echo "scratch $w" >&2
echo "RE-006 #3915 $1"
sha256sum "$f"
if [[ $1 == static ]]; then
    objdump --version | head -1
    readelf -SW "$f" | grep -E ' \.text | \.rodata '
    readelf -rW "$f" | grep -E '^0+(64df508|64df480) '
    trace() {
        local end
        end=$(awk -v a="0x$1" '$1==a {print $2}' work/index/node-115-fde.tsv)
        echo "FDE 0x$1 $end"
        objdump -dw -Mintel --start-address="0x$1" --stop-address="$end" "$f" |
            sed -E 's/ <.*//; s/[[:space:]]+$//' | grep -E "^ ($2):" | awk -F "\t" '{gsub(/ /,"",$2); print $1,$2,$3}'
    }
    trace 2703230 '270(327[15]|334e|335[8b]|336[39]|33[78].|339[69]|33a[59c]|33d0|33ed|34(b8|dc|e.|f.)|350.|3513|354.)'
    trace 2c6a640 '2c6a(651|715|74f|75.|76.|77.|7c9|7f.|80.|81.|82.|831|8e4|905)'
    trace 23ea310 '23ea(33[7a]|356|37[27]|3f3|430|7f[4c]|81[49]|820|88[af])'
    trace 23ebea0 '23ee(035|059|081|089|091|0[ab].|16c|19f|1a8)'
    trace 2c09ff0 '2c0a(36a|36f|380|383)'
    trace 2c26ca0 '2c26(cb[14]|d(8c|92)|e(2c|6[49]|ae|b[2f]|c.|d.))|2c27(3c[27]|40[08]|41[08]|42.|4[3-9].|4a.|4d0|4e.|4f.|50.|51.|52.|53.|54[136]|55e|564|5ac|5[b-c].|5d4|63.|64.|65.|66.|67.|68.|69.|6[a-e].|79.|7a.|7b1|7e[9e]|80f)'
    trace 23e7280 '23e7(29[147ad]|2a0|2fc|30.|31[38]|345|54[7c]|55[06c]|56[6a]|57.|58.|59[29]|5ea|5f.|60.|61.|62.|63.|64.|85.|86.|89.|8[a-f].|90.|91.|92[26])'
    trace 2455120 '2455(13[14e]|1c[ace]|1d.|1e.|1f3|212|216|21[be]|225|23[4af]|242|27[7e]|28.|29[49]|2af|2bd|2f[26a]|30.|311)'
    trace 2322930 '23229(3[8bf]|4.|52|5d|6.|7.|8.)'
    trace 2c3a010 '2c3a01.|2c3a(127|132|17d|188|33e|349)'
    python3 - <<'PY'
import struct
with open("artifacts/node/115/hl-node","rb") as f:
    f.seek(0x5ec760)
    raw = f.read(20)
print("5ec760", raw.hex(), *(hex(0x5ec760+x) for x in struct.unpack("<5i",raw)))
PY
    q=research/work-items/RE-010-node115-exchange-perp-match-entry
    for script in maker-builder-3919/probe.py maker-lifetime-3919/trace.py limit-inputs-3919/probe.py; do
        echo "python3 -B $q/$script"
        python3 -B "$q/$script" > "$w/trace"
        cmp "$w/trace" "$q/${script%/*}/static.log"
        sha256sum "$q/${script%/*}/static.log"
    done
    exit 0
fi
[[ $1 == rust ]]
cargo +stable -V
rustc +stable -V
s=src/node115-orderbook
git rev-parse HEAD:"$s" 11d3a73110:"$s"
sha256sum "$s/Cargo.lock" "$s/src/matching.rs" "$s/tests/integration.rs" "$p/probe.rs"
echo "cargo +stable test --locked --offline --manifest-path $s/Cargo.toml"
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" >"$w/base" 2>&1
grep -E 'test result|maker_and_taker|cancel_modify' "$w/base"
mkdir -p "$w/book/tests"
cp "$s"/Cargo.{toml,lock} "$w/book/"
ln -s "$PWD/$s/src" "$w/book/src"
for d in $(awk -F'"' '/^name = "node115-/{print $2}' "$w/book/Cargo.lock"); do
    [[ $d == node115-orderbook ]] || ln -s "$PWD/src/$d" "$w/$d"
done
cat "$s/tests/integration.rs" "$p/probe.rs" > "$w/book/tests/integration.rs"
for test in modify_builder_3915 explicit_reinsertion_3915; do
    echo "cargo +stable test --locked --offline --manifest-path \$w/book/Cargo.toml --test integration $test -- --exact --nocapture"
    status=0
    cargo +stable test --locked --offline --manifest-path "$w/book/Cargo.toml" --test integration "$test" -- --exact --nocapture > "$w/$test" 2>&1 || status=$?
    sed -n '/^running 1 test/,$p' "$w/$test"
    echo "exit $status"
    if [[ $test == modify_builder_3915 ]]; then
        [[ $status == 101 ]]
        grep -qx 'retention differences 4/6' "$w/$test"
    else
        [[ $status == 0 ]]
        grep -qx 'retention differences 0/6' "$w/$test"
    fi
done
