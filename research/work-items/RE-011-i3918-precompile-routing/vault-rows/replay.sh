set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
rustc -V
cargo -V
python3 -V
readelf --version | sed -n '1p'
sha256sum "$f" src/evm/Cargo.lock src/evm/src/address_reads/{vault_rows,vault_index}.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(38e06a0|4553090|44ab020|44acdc0)\.'
readelf -rW "$f" | grep -E '^0+(64dfb50|64e5070|64e6e90|646e558) '
python3 "$q/layout.py"
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" -- --test-threads=1 | sed '/^$/d;s/; finished in .*//'
done
