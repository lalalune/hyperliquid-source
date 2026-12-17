# RE-009 #3923 · Compact image chain admission

Linux x86-64 abci, node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source base ae7ebc875d255c0aa533dcda04b646f3e403b391. Static only.

## Evidence

The compact apply FDE in ../ranges.tsv is checked against .eh_frame and its complete target hash. See offline.log for ELF VA instructions. At 0x5a04ebb RCX comes from engine +0x450. After the count branch to 0x5a06290, 0x5a04f52 compares byte [RCX+0xb9a] with 3. Inequality reaches the features_ok assertion at 0x5a062b6 before begin at 0x5a04fe9. The chain interpretation follows RE-009-state-encoder-layout-115 and the existing Locus codec. This is a state read, independent of block metadata.

## Implementation and comparison

The node115-abci state constructor now keeps that raw byte for the shared checkpoint and prepared-row guard and engine.rs direct replay admission. Synthetic states retain the prior caller input. The replay fixture error enum exposes direct rejection. Existing compact success fixtures explicitly set Mainnet. The new checkpoint_execution regression failed at tag 0 on base (before.log). All 256 count errors precede the chain gate, 255 mismatches preserve state in both entry points and byte 3 advances despite a conflicting fixture tag. Four static mutations independently break the operand, immediate or branch checks. See offline.log for 147 debug passes, one ignored, 17 release passes and repository checks.

## Reproduce

From root with locked local dependencies and tools in offline.log, run the regression on base with only the new test appended, then run the full checks on this change.

```sh
p=research/work-items/RE-009-node115-abci-checkpoint-execution/image-chain
python3 "$p/check.py"
for span in 5a04ebb:5a04ec3 5a04f29:5a04f5f 5a04fde:5a04fee 5a062b6:5a062cf; do
  objdump -d -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} artifacts/node/115/hl-node
done
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test checkpoint_execution restored_chain_controls
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo test --release --locked --offline --manifest-path src/node115-abci/Cargo.toml --test checkpoint_execution
make verify catalogue-check
```

No compiled comparison, normalization, runtime execution or gate claim. Errors project diagnostic exits. The compact input is already materialized. Next bind the nested block fields to admission and clock rotation.
