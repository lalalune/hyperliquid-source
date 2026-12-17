set -euo pipefail
d=$(dirname "$(dirname "$0")")
b=src/node115-base
c=src/node115-latency-ema-projection
n=artifacts/node/115/hl-node
echo "RE-001 #3906 node #115 Linux x86-64"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
sha256sum "$n" "$b"/{Cargo.lock,src/daily_liner.rs,tests/collector_producer.rs} "$c"/{lib,line}.rs
rustc --version
cargo --version
python3 --version
python3 -B "$d/verify.py" --self-test
for q in collector-key-input collector-line; do
    python3 -B "$d/$q/check.py" | diff - "$d/$q/offline.log"
    echo "$q identical"
done
awk '$4 ~ /^0x(5a71e|5a328[d-e]|5a329[b-d]|5b80e[e-f]|5b80f[01ef]|4d55b9)/' "$d/instructions.tsv"
grep -E '^0x4e3df(b|c|d)' "$d/collector-line/offline.log"
rustfmt --edition 2024 --check "$b/src/daily_liner.rs" "$b/tests/collector_producer.rs"
for profile in dev release; do
    echo "$profile"
    cargo test --locked --offline --manifest-path "$b/Cargo.toml" --profile "$profile" --test collector_producer --test collector_writer --test collector_sample --test daily_liner -- --test-threads=1 | sed 's/; finished in .*//; /^$/d'
done
