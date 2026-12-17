# RE-012 #3921 Info API selected descriptor to position price

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 787c809a0f3cf93ac257feabc6ad6587b47aad97. Independently authored src/info-api/src/position/descriptor.rs exported by position.rs. Previously the caller supplied projected rows. scan_selected_tiers consumes selector output and supplied snapshot bytes, chooses either collector and invokes scan_position.

## Evidence

Change types: non-ui
Test results: [21 focused tests](tests.log) passed on the complete run. Both builds matched 1536/1536 cases including 64 binary64 price hits and 384 local snapshot failures. A strict upper bound disagreed 20 times.
Runtime logs: [raw FDE, relocation, four mutated window controls and comparison counts](offline.log).
Proof of change: 0x2f0641d loads the position dword at +56. The call at 0x2f0642b uses RELATIVE slot 0x64e6dc0 to FDE 0x3c43150..0x3c432f4. In its ready path keys below 50 select 0x64fb8f0 + 32*key. Other successful paths use an outer ring value at base +72*i+8 or tree value at node +64*i. At 0x3c43272 those two paths take the address of value +24. All return the descriptor pointer at output +16 (0x3c43289). The caller reloads it from stack +0x178. NEG overflows only for word 2^63, selecting the tree. All other valid capacities choose the ring. Both feed the call at 0x2f065d1. See sibling position-ring-rows and position-tree-rows for projection evidence, position-scan-assets for deferred lookup. At 0x2f068df JB rejects upper below product. Equality keeps the first row.

Synthetic inputs pair a wrapped ring and a two-entry leaf with the same logical keys. Also exercised null tree, short storage, adjustment failure, wrong group, signed and zero quantities, exponents 0/2/20, negative second word and thresholds around two million. Snapshot failure is local validation. Other selector words, initialization, outer storage search, diagnostics and helper construction remain outside this interface. Next trace the separately supplied adjustment at 0x38b54b0 from the selector words and quantity.

## Reproduce

Run at this packet's commit from the repository root on Linux x86-64 with work/ present. The replay uses position-scan-base/replay.py for digest checks, disassembly and rustc --edition=2021 at opt levels 0 and 3. Text VA minus 4096 gives file offsets. Tool versions and window hashes are in the log. Cargo locks unchanged. Only independent Rust runs.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
python3 -B research/work-items/RE-012-i3921-info-api-reference-placements/position-selected-tiers/replay.py
for crate in node115-risk-candidate-scan info-api; do
    cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
make verify catalogue-check
```

Static comparison only. No masks, compiled identity, allocation or diagnostic equivalence, runtime comparison, registry or gate request.
