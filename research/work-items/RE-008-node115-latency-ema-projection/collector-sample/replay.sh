set -euo pipefail
b=src/node115-base
d=$(dirname "$(dirname "$0")")
n=artifacts/node/115/hl-node
echo "RE-001 #3906 Linux x86-64 node #115"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
sha256sum "$n" "$b"/{Cargo.lock,src/time.rs,tests/collector_sample.rs} src/node115-time-producer/src/lib.rs src/node115-latency-ema-projection/line.rs
rustc --version
cargo --version
objdump --version | head -1
python3 -B "$d/collector-line/check.py" | diff - "$d/collector-line/offline.log"
python3 -B "$d/collector-json/check.py" | diff - "$d/collector-json/offline.log"
grep -E '^0x(4e3dfca|4e3dff4|4e3dffe|4e3e01a|4e3e10f|4e3e121|4e3e126|4e3e129|162974[68c]|50e8a35) ' "$d/collector-line/offline.log"
grep -E '^0x(57a6f4a|57a6f5b) ' "$d/collector-json/offline.log"
readelf -rW "$n" | grep -E '^000000000(64e1160|64dfff0|64e0990) '
readelf -wf "$n" | grep -E 'pc=000000000(162a760|5c842e0|5c84210|1628f50)'
for pair in 162a760:162a996 5c842e0:5c843a9 5c84210:5c842d6; do
    objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$n" | sed 's/ *<.*//;s/[[:space:]]*$//'
done
rustfmt --edition 2024 --check "$b/tests/collector_sample.rs" "$b/src/time.rs"
for profile in dev release; do
    echo "$profile"
    cargo test --offline --locked --manifest-path "$b/Cargo.toml" --profile "$profile" --test collector_sample --test collector_calendar --test time_conversions -- --test-threads=1 | sed 's/; finished in .*//; /^$/d'
done
