# RE-002 vendored-crates p16: EpochValues pretty JSON writers 0x3be68f0, 0x3be6b90

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #11389 (vendored-crates part p16).

## Result

Two complete #115 FDEs (1,338 bytes) equal two rebuilt functions outside their relocation fields:
597/597 bytes of each, 605 and 606 bytes raw-equal in the unlinked objects. Both are the serde-derived
`Serialize::serialize` of a two-field struct for `&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`.

| #115 FDE | bytes | called from | rebuilt instance |
|---|---|---|---|
| 0x3be68f0..0x3be6b8d | 669 | 0x420af50 (staking record writer, key `epoch_values`) | `EpochValues<V72>` |
| 0x3be6b90..0x3be6e2d | 669 | 0x420b1a0 (foundation record writer, key `epoch_values`) | `EpochValues<V24>` |

## Observations (from #115)

- Each FDE writes `{`, the key `initial_round` through `Compound::serialize_key::<str>` (0x4713ba0), `: `, the value
  through `serialize_u64` (0x4504e20), then calls an out-of-line `serialize_entry` for the key `round_to_val`
  (0x4648e30 for the first FDE, 0x464a260 for the second) and closes the object with the PrettyFormatter indent loop.
- The two key strings are at 0x7bacc4 and 0x7bacd1 in #115. `verify.py` checks that the 12 bytes each relocation
  field points to in #115 equal the bytes the rebuilt object points to.
- `initial_round` is read from offset 0x20 after the key is written; `round_to_val` is passed by address at offset 0.
- The two #115 bodies are identical outside their relocation fields; their `serialize_entry` callees differ. The
  callees go on to `collect_seq` over a deque-or-tree pair store (0x460dde0 is registered as
  `node115-i3929-psj-460dde0`).

## Build (what made the bytes agree)

- `harness/` is a copy of the [RE-010 exchange-state serializer harness](../RE-010-node115-exchange-state-serializers/)
  (lib crate `state_serializers`, bin crate, thin LTO, overflow checks, rustc 1.95.0, crates from `src/*/vendor`) with
  a module `epoch` added to `l/src/lib.rs`. Its other records are kept as company code; in scratch builds
  without them `serialize_key::<str>` came out with another size.
- **itoa 1.0.11** (the version #115 links, research/work-items/RE-002-node115-data-objects/versions.tsv) instead of the
  RE-010 harness's itoa 1.0.19. In scratch builds with 1.0.19 the u64 writer was inlined into
  `serialize_entry::<str, Round>`, that entry stayed out of line and the body was shorter than #115's. With 1.0.11
  `serialize_u64` stays a separate function and the entry is inlined, as in #115. The change is one `[patch]` line and the lock entry.
- `Round` is a one-field newtype over u64. A u64 newtype field otherwise shares one merged `serialize_entry` with the
  other newtypes of the crate (seen in the scratch builds).
- The scratch-build observations in this section are not part of the committed evidence; `offline.log` records
  only the final harness.

## Inference and limits

- `EpochValues { initial_round: Round, round_to_val: L1Map<Round, V> }` is the name and layout used by the
  repository's JSON reader harnesses; the field names are the #115 strings. `V72` and `V24` are stand-ins of
  72 and 24 bytes chosen from the 80- and 32-byte entries of the two `serialize_entry` callees. The value types
  are not established, and they do not enter these two bodies except through the callee address.
- Relocation fields are filled from #115: direct destinations are decoded from the #115 code, GOT destinations
  read from the #115 GOT, and each rebuilt symbol is bound to one destination. Nothing here is linked at the node
  addresses. Section-relative fields into relocated data (panic locations) are bound by section and addend only.
- Component: each window follows its caller (`staking` for 0x3be68f0, `foundation` for 0x3be6b90). The code is
  serde-derive output for those records; the serde and serde_json helpers it calls are not credited here.

## Reproduce

    python3 research/work-items/RE-002-node115-vendored-p16-epoch-values/verify.py

It builds the harness twice from clean (`--offline --locked`), requires equal results, runs five negative controls
(flipped opcode and target bytes, truncated body, missing relocations, wrong relocation kind) and checks
`bodies.bin` and `records.json`. `--write` regenerates those two files. The log of that run is `offline.log`.
