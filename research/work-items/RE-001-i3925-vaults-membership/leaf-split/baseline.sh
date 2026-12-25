set -euo pipefail
d=research/work-items/RE-001-i3925-vaults-membership
s=src/node115-vault-weight-update
base=${1:-2bd98a268642865c6ccda5cd5cdc7fa1306d5541}
mkdir -p work/vleaf/base
for file in Cargo.lock Cargo.toml amount.rs lib.rs membership.rs; do
    git show "$base:$s/$file" >"work/vleaf/base/$file"
done
cargo build -q --locked --offline --manifest-path work/vleaf/base/Cargo.toml --target-dir work/vleaf/base/target
rustc --edition=2021 "$d/leaf-write/probe.rs" --extern node115_vault_weight_update=work/vleaf/base/target/debug/libnode115_vault_weight_update.rlib -o work/vleaf/probe
PYTHONPATH=tools python3 -B "$d/leaf-split/replay.py"
