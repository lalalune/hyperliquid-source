# RE-009-i11359: compact Locus scalar to native root-row transition

- Component ID: `abci`, synchronization/state-root validation under #11359.
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Validation base: `589577fc5aa78b123f1bbdc8ffbe602a0c30708e`.
- Claim status: selected byte/schema semantics observed in the authenticated target; independently authored Rust implemented; complete Locus/root/synchronization gates remain open.
- Scope included: compact `chn`, `pdl`, `hcm`, and `pmu` inputs and Locus children 5, 6, 13.0, and 14. No open-PR file or native address is used.
- Scope excluded: the other twelve Locus inputs, HyperEVM slot 31, full slot 0, whole Exchange roots, checkpoint decoding/authentication, certificates, native replay, and shared integration.

## Evidence

Coordinates are ELF virtual addresses. `records.json` pins nine indexed FDE owners, seventeen instruction spans, four direct named-writer calls, the four-entry `chn` jump table and literals, three `hcm` literals, and the indirect binding from the `hcm` visitor to the common qword writer. `verify.py` authenticates the full target before reading any pin, derives file offsets through ELF `PT_LOAD` mappings, and independently checks FDE containment.

The raw one-byte visitors at `0x141b650` and `0x1419d40` append the `chn` and `pdl` bytes without widening. The `hcm` visitor at `0x44ebe70` writes tags 0, 1, and 2 as qwords; constructor `0x44ebfc0` creates one child row. The common qword visitor at `0x14199b0` appends eight bytes. The named writers map tags to exactly `Local`/`Sandbox`/`Testnet`/`Mainnet` and `disabled`/`reduceOnly`/`enabled`.

Compact offsets are `pmu +0xb90`, `pdl +0xb98`, `hcm +0xb99`, and `chn +0xb9a`. This yields:

| Locus row | Input | BLAKE3 preimage / shape |
| --- | --- | --- |
| 5 | `chn` | One byte |
| 6 | `pdl` | One byte |
| 13 | `hcm` | Nested row 0 containing the tag as LE64 |
| 14 | `pmu` | Original LE64 |

This packet does not cite or modify the guarded top-level root addresses or files in PR #11490. The selected raw/named writer addresses above are absent from every open PR at selection time.

## Independent implementation and oracle

`src/node115-locus-scalar-root` is new MIT Rust. It reuses the existing target-bound BLAKE3 and `ReductionNode` types but independently implements compact admission, enum validation, offsets, row ownership, and preimage widths. It has no network code and no unsafe code. `Cargo.lock` fixes the actual path dependency graph.

`oracle.py` uses the existing pure-Python BLAKE3 implementation in `RE-009-node115-hash-signature-tracker-root/reference.py`, SHA-256 pinned as `a506be29cff87c47c46eb315dcb0b14bd8610af6aa59872c15b089674e147be6`. That implementation passes six published BLAKE3 vectors before use. It does not call the new Rust or the Rust BLAKE3 crate. `oracle.tsv` contains twelve enum combinations with both boolean values and varied qwords, plus a separate `1<<63` case.

Rust fixtures parse those static values and compare all 52 leaf digests. Additional tests cover all 24 enum/boolean combinations, `u64::MAX`, the zero-width distinction, present default `hcm`, per-field isolation, ten invalid-tag variants, and eleven short/trailing extents. The Python verifier also flips every oracle digest (52 controls), every pinned native instruction (17 controls), every direct call opcode (4 controls), and two target-identity controls.

## Reproduce

From the repository root on Linux x86-64 with Rust/Cargo 1.95.0 and the pinned target:

```sh
python3 research/work-items/RE-009-i11359-locus-scalar-root/oracle.py \
  > research/work-items/RE-009-i11359-locus-scalar-root/oracle.tsv
python3 -B research/work-items/RE-009-i11359-locus-scalar-root/verify.py
CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true \
  CARGO_TARGET_DIR=$PWD/work/i11359-locus-scalars/target \
  cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-locus-scalar-root/Cargo.toml
make verify catalogue-check
```

Static analysis only. No captured executable or emulated target instruction was run. No public node network, live chain data, signing, key, paid sync, submodule update, main push, or merge is involved.

## Results and limitations

Final command output is retained in `offline.log`; packet file hashes are in `MANIFEST.sha256`. On Linux x86-64 with Rust 1.95.0, the locked offline component run passed 6 tests, and the static verifier passed all 9 FDE owners, 17 instruction pins, 4 calls, 8 enum/literal/indirect bindings, 13 independent oracle rows, and 75 mutation/identity controls. `make catalogue-check` passed. `make verify` authenticated the target, signatures, and 39 imports, then stopped on the unchanged base-owned `RE-001-i3914-l1-shared-unwind-rebuilt/verify.py` digest mismatch; complete `make verify` and repository-wide `make test` are not claimed. No raw-equal compiled-code window is registered and no source-to-native function identity is claimed. The oracle establishes independently calculated BLAKE3 values for the binary-backed schema, not parity with a recorded network root.

Only four of sixteen Locus inputs are supplied. The other Locus children and HyperEVM remain missing; there is no complete state-root or synchronized-state result. Invalid-tag and exact-size checks are local fail-closed fixture admission, not claims about native behavior on corrupt process memory. No acceptance gate changes. Next integrate this fragment only after the remaining Locus child layouts and their compact ownership are established, or separately close one still-missing Locus collection subtree.
