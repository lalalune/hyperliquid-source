set -e
s=src/node115-transient-rollback-branches
r=research/work-items/RE-011-node115-transient-rollback-branches
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
for x in address-growth transfer-frame account-undo; do
 python3 "$r/$x-i3918/replay.py" >work/paired-$x.log
 cmp work/paired-$x.log "$r/$x-i3918/offline.log"
 echo "$x identical"
done
