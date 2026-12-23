#!/bin/bash
set -euo pipefail
s=src/node115-spot-price-band
p=research/work-items/RE-004-node115-order-band-source
d=$p/spot-seeded-lookups
bash "$p/spot-exclusion-descent/check.sh"
python3 "$d/edges.py"
cargo +1.95.0 clippy --offline --locked --all-targets --features seeded --manifest-path "$s/Cargo.toml" -- -D warnings
for profile in dev release; do
    cargo +1.95.0 test --offline --locked --features seeded --profile "$profile" --manifest-path "$s/Cargo.toml"
done
rustc +1.95.0 --edition 2021 --crate-type lib --crate-name observed_hash src/node115-u64-key-hash/fresh.rs -O -o "$s/target/libobserved_hash.rlib"
rustc +1.95.0 --edition 2021 -O --extern observed_hash="$s/target/libobserved_hash.rlib" -o "$s/target/check-words" - <<'RS'
fn main() {
    let mut count = 0;
    for line in std::io::stdin().lines() {
        let fields: Vec<u64> = line.unwrap().split_whitespace().map(|x| x.parse().unwrap()).collect();
        assert_eq!(observed_hash::fresh_hash(fields[0],fields[1],fields[2]),fields[3]);
        count += 1;
    }
    assert_eq!(count,41);
    println!("{count} retained #115 RAX results matched");
}
RS
"$s/target/check-words" < research/work-items/RE-014-u64-key-hash-115/target-smoke.tsv
