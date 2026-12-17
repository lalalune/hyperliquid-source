# RE-007 #3920 · JSON decoders for the HIP-3 enums

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: do derived `Deserialize` implementations compile to the captured JSON
enum decoders? Four complete FDEs (2,939 bytes) match outside relocation fields.
None is raw-equal. Results are in [records.json](records.json).

| FDE | Bytes | Enum | Variant names |
| --- | ---: | --- | --- |
| `0x44a0eb0` | 684 | `DisabledState` | four states |
| `0x44a2ed0` | 720 | `ShortMode` (inferred name) | `e`, `x`, `d` |
| `0x44a32a0` | 720 | `TradingMode` (inferred name) | `disabled`, `reduceOnly`, `enabled` |
| `0x44a3570` | 815 | `StarAction` | eight `hip3Star` actions |

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) on Linux x86-64.
- Proof of change: [Full comparisons](records.json) with every relocation destination resolved.
- Runtime logs: [Static comparison and reconstructed Rust only](offline.log). No node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-identity-batch-6/verify.py
```

Bounds, relocation checks and corruption controls (86) are those of
RE-007-node115-dex-registry-identity-batch-4.

The harness uses `serde_json` 1.0.151, from the published archive with SHA-256
`c841b55ecdae098c80dcae9cf767f6f8a0c2cdb3416bbef72181df4d0fe73f14`. With 1.0.154
the code is equal but `SliceRead::discard` panics at `read.rs:597`; the target
says `read.rs:570`, as does 1.0.151. Other releases were not all tested.

## Limits

The variant names of the two inferred enums come from the name tables at
`0x648a6a8` and `0x648a6d8`, used by their `variant_seed` callees. Those callees
are not compared here. Ownership of the two enums is inferred from their position
beside the deploy-action code. The variant count, not the names, shapes these
bodies.

## Not matched

- `0x2bc44a0` (710), `0x2bc6720` (672), `0x2bc69c0` (672) and `0x2bc6c60` (873)
  decode the same four enums. They keep the `visit_enum` result on the stack and
  test a flag. Module placement, reader type and 1 to 200 codegen units did not
  reproduce this.
- Derived decoders for `Hip3State` and `Hip3Limits` have the captured call
  structure but not the code. The closest is `0x1f17dc0` (3,698 bytes), where
  about 79% of normalized instructions align. That form needs `daily_px_range`
  to be `NonZeroU64`; `u64` was clearly worse.

The `identity` gate stays false.
