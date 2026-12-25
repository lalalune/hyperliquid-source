set -euo pipefail
p=research/work-items/RE-001-i3925-vaults-membership
q=$p/sparse-reserve
s=src/node115-vault-weight-update
rustc -Vv
cargo -V
python3 -V
objdump --version |head -1
sha256sum artifacts/node/115/hl-node "$s"/{Cargo.lock,lib.rs,amount.rs,membership.rs,reserve.rs} tools/risk_position_update115.py
bash "$p/index-resize/target.sh" | diff "$p/index-resize/target.txt" -
for profile in debug release; do
    flags=()
    if [[ $profile == release ]]; then flags+=(--release); fi
    bash "$p/index-resize/build.sh" "$profile" "${flags[@]}"
    PYTHONPATH=tools python3 -B "$p/index-resize/replay.py"
    rustc --edition=2021 "$q/probe.rs" --extern node115_vault_weight_update="work/vrbuild/$profile/libnode115_vault_weight_update.rlib" -o work/vrprobe
    PYTHONPATH=tools python3 -B "$q/sparse.py"
    cargo test --offline --locked -q --manifest-path "$s/Cargo.toml" "${flags[@]}"
done
