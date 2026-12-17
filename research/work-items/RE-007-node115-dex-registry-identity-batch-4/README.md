# RE-007 #3920 · HIP-3 serde encoders from derived source

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: do ordinary `serde` derives over the recovered HIP-3 records compile
to the captured encoders? For 45 complete FDEs (48,342 bytes), yes. All 43,334
bytes outside 4-byte relocation fields are equal. None is raw-equal, because
each body has relocations. Full results are in [records.json](records.json).

| Type | FDEs matched |
| --- | --- |
| `Hip3State` | 9 of 9 |
| `Hip3Limits` | 6 of 6 |
| `Hip3Schema` | 9 of 9 |
| `DexMetadata` | 6 of 7 |
| `AdmissionSets` (`as`, `mes`) | 3 of 9 |
| `DeployerFeeState` (`df: {fs, gm}`, `lct`) | 5 of 6 |
| `Hip3DeployAction` | 7 of 7 |

Counts are against the encoders tried here, not all FDEs of each type.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](records.json) with every relocation destination resolved.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-4/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-node115-dex-registry-identity-batch-4/harness/Cargo.toml --target-dir work/b4-test
```

## What is checked

The verifier rebuilds the harness nine times from one source, changing only the
cfg set and the number of codegen units. Bounds come from the target's unwind
table. Each relocation is then resolved in the captured image:

- Constants and field names: the whole constant is compared.
- Panic locations: crate-relative path, line and column are compared. The
  `serde_json` lines rule out 1.0.140, which gives the same code but other
  lines. They do not select one release: `ser.rs` is identical in 1.0.151 and
  1.0.154. The harness uses 1.0.154 because it is vendored here; the target's
  `read.rs:570` fits 1.0.151 (RE-002-node115-deps-wave-json-version).
- Switch tables: every entry must reach the same offset in the function.
- Imports: the GOT or PLT slot must name the same symbol.
- Functions: the destination must be an FDE start, and callee symbols and
  captured addresses must be one-to-one within each build and captured copy.
  The callee bodies themselves are not compared here. `DexMetadata` does call
  the matched `Hip3State`, `Hip3Schema` and `Hip3Limits` addresses.

Each FDE must also reject a shifted end, a changed opcode and a change in every
relocation field (1,342 controls).

## Findings

- `DexMetadata` is an enum with struct variants. `schema` is boxed, and
  `hip3_backstop_liquidator_state`, `ss` and `df` are skipped when empty.
- `asset_to_oi_cap` and `sub_deployers` are a two-form association, a ring of
  pairs or a B-tree, written with `collect_seq`.
- `Hip3DeployAction` has 15 unit variants, then `Hip3Star` holding an inner
  enum. The JSON switch at `0x2bc8160` gives the same inner order as
  `src/dex-registry`: `cancelAll` is 4 and `setOracle` is 7.
- The existing `src/dex-registry` MessagePack encoders for limits, schema, state
  and deploy actions emit the same bytes as this source in both layouts, so the
  crate needs no change. Schema was compared with empty `sub_deployers`.

## Inferred or modelled

Type and field names not present as strings, module placement and codegen-unit
counts are inferred. `#[inline(never)]` on `Assoc::eq`, `cap_field` and `newtype`
stands in for the original inlining decisions. `cfg` sets add second users of
shared helpers so LLVM keeps arguments that the capture also keeps.
`daily_px_range` as `NonZeroU64` is inferred from field placement. `Backstop`,
`DeployerFees`, `SettleState` and `Guard` have placeholder fields; only the
offsets and emptiness tests used by `DexMetadata` are supported.

## Not matched

| FDEs | Bytes each | Remaining difference |
| --- | ---: | --- |
| `0x2bc33c0` `0x44a0260` `0x549e0e0` | 985 | one extra register copy after each tree-root test |
| `0x2bc37a0` `0x449fdd0` `0x549e870` | 1,167 | the same |
| `0x449f3b0` (`DexMetadata`) | 1,031 | variant writer is copied before `end`; `ss` is tested later |
| `0x44a1410` (`DeployerFeeState`) | 578 | float writer is outlined with another signature |

Whole-ELF identity and linker placement are out of scope. The component
`identity` gate stays false.
