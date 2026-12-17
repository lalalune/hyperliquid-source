set -e
# Run from the repository root.
s=src/node115-transient-rollback-branches
d=research/work-items/RE-011-node115-transient-rollback-branches
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
for x in address-growth compact rehash-unwind bucket-release slot-image slot-erase mixed-images checkpoint-images; do
 python3 "$d/$x-i3918/replay.py" >work/$x.log 2>work/$x.err
 cmp work/$x.log "$d/$x-i3918/offline.log"
 echo "$x identical"
done
