set -euo pipefail
s=src/node115-vault-weight-update
p=research/work-items/RE-001-i3925-vaults-membership
q=$p/sparse-writer
rustc -Vv
cargo -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node "$s"/{Cargo.lock,lib.rs,amount.rs,membership.rs,reserve.rs} tools/risk_position_update115.py
for profile in debug release; do
    flags=()
    if [[ $profile == release ]]; then flags+=(--release); fi
    bash "$p/resizing-writer/build.sh" "$profile" "${flags[@]}"
    cargo test --offline --locked -q --manifest-path "$s/Cargo.toml" "${flags[@]}"
    PYTHONPATH=tools:$p/sparse-reserve:$p/vacant-writer python3 -B "$q/writer.py"
done
