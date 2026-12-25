#!/usr/bin/env bash
set -euo pipefail
leaf=research/work-items/RE-001-i3925-vaults-membership/indexed-writer
p=${1:-$leaf}
s=src/node115-vault-weight-update
export CARGO_TARGET_DIR=$PWD/work/vleaf
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node "$s"/{Cargo.lock,lib.rs,amount.rs,membership.rs} "$leaf"/{probe.rs,replay.py} tools/risk_position_update115.py
for profile in debug release; do
    flags=()
    if [[ $profile == release ]]; then flags+=(--release); fi
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    cargo build -q --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    rustc --edition=2021 "$leaf/probe.rs" --extern node115_vault_weight_update=work/vleaf/$profile/libnode115_vault_weight_update.rlib -o work/vleaf/indexed
    PYTHONPATH=tools python3 -B "$p/replay.py"
done
