set -eu
p=research/work-items/RE-005-node115-event-context-id
d=$p/record-growth-allocator
bash "$p/record-growth/build.sh" "$1"
cargo rustc --manifest-path "$d/Cargo.toml" --release --locked --offline -j4 --target-dir "$1" -- -Csave-temps --extern ledger="$PWD/$1/libledger.rlib" -Cllvm-args=-inline-threshold=100
