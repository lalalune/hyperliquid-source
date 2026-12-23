set -euo pipefail
d=research/work-items/RE-001-i3925-vaults-membership
s=src/node115-vault-weight-update
base=${1:-7944ec8d680f7966a62233b41a1afc1c755f87e2}
mkdir -p work/vleaf/base
for file in Cargo.lock Cargo.toml amount.rs lib.rs membership.rs; do
    git show "$base:$s/$file" >"work/vleaf/base/$file"
done
cargo build -q --locked --offline --manifest-path work/vleaf/base/Cargo.toml --target-dir work/vleaf/base/target
rustc --edition=2021 "$d/leaf-write/probe.rs" --extern node115_vault_weight_update=work/vleaf/base/target/debug/libnode115_vault_weight_update.rlib -o work/vleaf/probe
PYTHONPATH=tools python3 -B "$d/internal-split/replay.py"
