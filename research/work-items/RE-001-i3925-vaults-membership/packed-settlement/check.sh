set -euo pipefail
p=research/work-items/RE-001-i3925-vaults-membership
q=$p/packed-settlement
s=src/node115-vault-weight-update
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node "$s"/{Cargo.lock,lib.rs,amount.rs,membership.rs,reserve.rs} tools/risk_position_update115.py "$q"/{probe.rs,caller.py}
for item in occupied-balance vacant-writer index-resize; do
    bash "$p/$item/target.sh" | diff "$p/$item/target.txt" -
done
bash "$p/displaced-writes/sites.sh" | diff "$p/displaced-writes/sites.txt" -
export CARGO_TARGET_DIR=$PWD/work/vrbuild
for profile in debug release; do
    flags=()
    if [[ $profile == release ]]; then flags+=(--release); fi
    cargo build -q --locked --offline --manifest-path "$s/Cargo.toml" "${flags[@]}"
    rustc --edition=2021 "$q/probe.rs" --extern node115_vault_weight_update="$CARGO_TARGET_DIR/$profile/libnode115_vault_weight_update.rlib" -o work/vsettle
    rustc --edition=2021 "$p/displaced-writes/probe.rs" --extern node115_vault_weight_update="$CARGO_TARGET_DIR/$profile/libnode115_vault_weight_update.rlib" -o work/vsequence
    cargo test -q --locked --offline --manifest-path "$s/Cargo.toml" "${flags[@]}"
    PYTHONPATH=tools:$p/sparse-reserve:$p/vacant-writer python3 -B "$q/caller.py"
done
