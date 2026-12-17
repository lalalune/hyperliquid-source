set -eu
p=research/work-items/RE-005-node115-action-named-wire/governance-category-field
c=src/node115-governance-codec
python3 -V
rustc -V
objdump --version | head -1
python3 "$p/check.py" | diff - "$p/target.log"
for flags in '' '--release'; do
    cargo test --offline --locked --manifest-path "$c/Cargo.toml" $flags
done
