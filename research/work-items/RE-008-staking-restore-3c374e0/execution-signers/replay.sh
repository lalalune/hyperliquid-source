set -euo pipefail
r=research/work-items/RE-008-staking-restore-3c374e0/execution-signers
s=src/node115-staking
q=research/work-items/RE-012-node115-gossip-stake-projection
sha256sum "$q"/{cases.jsonl,records.json}
for mode in debug release; do
  flag=
  if [[ $mode == release ]]; then flag=--release; fi
  cargo test --offline --locked --manifest-path "$s/Cargo.toml" $flag --test execution_signers --test signer_weights_115 --test proposer_stakes
  cargo build --offline --locked --manifest-path "$s/Cargo.toml" $flag
  rustc --edition 2024 "$r/compare.rs" -L dependency="$s/target/$mode/deps" --extern node115_staking="$s/target/$mode/libnode115_staking.rlib" -o work/compare-signers
  python3 "$r/input.py" | work/compare-signers
done
