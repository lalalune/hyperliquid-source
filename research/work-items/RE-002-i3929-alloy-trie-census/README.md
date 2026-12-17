# RE-002-i3929-alloy-trie-census

- **Issue**: `#3929` (node #115 unwind-start denominator growth, lower half of `.text`)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Harness**: `harness/` (bin crate): alloy-trie 0.9.5, alloy-primitives 1.6.1 `[asm-keccak]`, keccak-asm 0.1.8 + sha3-asm 0.1.8, nybbles 0.4.8, tracing 0.1.41 `[log]`, tracing-core 0.1.34, log 0.4.35 `max_level_off`, tikv-jemallocator 0.6.0; rustc 1.95.0, `opt-level=3`, `overflow-checks`, thin LTO, `-C save-temps`.
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"`, crate `alloy-trie 0.9.5` (MIT OR Apache-2.0). No first-party credit, no gate change.
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Result

15 previously unregistered `.text` FDEs, 17,363 B (16,159 raw-equal), all relocation-qualified and
Location-proven against `z_vendor/alloy-trie`: `HashBuilder<K>::resize_masks` (3 copies),
`HashBuilder<K>::log_key_value` (4), `ProofRetainer<K>::retain_branch_proof` (3),
`ProofRetainer<K>::retain_extension_proof` (3), `AddedRemovedKeysTracking::track_branch` and
`track_nontarget`. 9 of them (10,533 B) lie below the `.text` midpoint 0x3c04e80, 6 (6,830 B) above.
Every number here is in `offline.log`.

## Observations behind the harness pins

- The target's `HashBuilder::update` copy at 0x1441bc0 references `z_vendor/keccak-asm/src/state.rs:113`
  (logged). In keccak-asm 0.1.9 that line is a comment; in 0.1.5..0.1.8 it is the `bsz - num`
  subtraction of `finalize`. The harness pins 0.1.8 (inference: some 0.1.5..0.1.8 release; 0.1.8
  chosen as the newest of them).

## Negative result (not registered)

`HashBuilder<K>::update` (0x1441bc0 and 0x141ff10, 21,668 B each) is **not** reproduced. The harness
copy has different inlining, and its size changes with the codegen-unit partition (16/1/4/256 CGUs:
20,472/25,574/20,408/20,988 B, see `offline.log`, measured with `bdiff.py`). It needs the real
instantiating crate's CGU context. Open unknown: which node crate instantiates the two update copies
(callers 0x1441a60/0x1447070 and 0x141fdb0/0x14253c0).

## Reproduce

```
cd research/work-items/RE-002-i3929-alloy-trie-census/harness
CARGO_TARGET_DIR=/tmp/atc RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd .. && python3 census.py --generate /tmp/atc/release/deps && python3 census.py --verify
python3 bdiff.py 1441bc0 /tmp/atc/release/hl_at_probe 'HashBuilder<K>::update' 0
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-alloy-trie-census
```
