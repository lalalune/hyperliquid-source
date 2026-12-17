set -euo pipefail
b=src/node115-base
d=$(dirname "$(dirname "$0")")
n=artifacts/node/115/hl-node
echo "RE-001 #3906 Linux x86-64 node #115"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
sha256sum "$n" "$b"/{Cargo.lock,src/{daily_liner,time,record_writer,cadence}.rs,tests/collector_writer.rs} src/node115-latency-ema-projection/line.rs
rustc --version
cargo --version
objdump --version | head -1
python3 -B "$d/collector-line/check.py" | diff - "$d/collector-line/offline.log"
grep -E '^0x(4e3dfca|4e3e01a|4e3e02c|4e3e0a4|4e3e0ad|4e3e0e3|4e3e0ea|4e3e0f6|4e3e121|4e3e129|4e3e133|4e3e13a|4e3e144|4e3e152|4e3e15a|4e3e162) ' "$d/collector-line/offline.log"
readelf -rW "$n" | grep -E '^000000000(64e0f58|64e0f80|64e0020|64e0990|64e0f88) '
readelf -wf "$n" | grep -E 'pc=000000000(1546570|14c3b30|14c37f0|4e3dfb0|50e89d0|1533e80|14c3950)'
objdump -d -Mintel --start-address=0x1546570 --stop-address=0x15466f3 "$n" | sed 's/ *<.*//;s/[[:space:]]*$//'
rustfmt --edition 2024 --check "$b/tests/collector_writer.rs" "$b/src/daily_liner.rs"
for profile in dev release; do
    echo "$profile"
    cargo test --offline --locked --manifest-path "$b/Cargo.toml" --profile "$profile" --test collector_sample --test daily_liner --test collector_writer -- --test-threads=1 | sed 's/; finished in .*//; /^$/d'
done
