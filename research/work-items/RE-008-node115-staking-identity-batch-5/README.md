# RE-008: node #115 staking identity, batch 5

Four complete staking functions rebuilt from independent Rust and compared
with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `delegated_wei` | `0x4221a90..0x4221c9b` | 523 | 3 | 511/511 |
| `checked_sum` | `0x434f410..0x434f57b` | 363 | 1 | 359/359 |
| `has_quorum` | `0x36c7f70..0x36c8424` | 1,204 | 12 | 1,156/1,156 |
| `epoch_profiles` | `0x36c7b30..0x36c7f6d` | 1,085 | 11 | 1,041/1,041 |

Names are ours, except `profiles` and `validator_profile`. Relocation bytes
are masked, and each target destination is checked separately. The linked
bytes are not claimed equal.

## Observations

- The delegated total is zero for a user with no row, and also when the sum
  overflows.
- The quorum check is false when the epoch has no snapshot, and when the
  snapshot gives an empty stake map. Otherwise the threshold comparison
  decides.
- The profile set holds 48-byte rows: a saturating stake sum, then two
  addresses. Its insert `0x3901070` compares the stake first. The validator
  key is not in the row.
- A repeated row panics with
  `assertion failed: profiles.insert(validator_profile)` at
  `l1/src/staking.rs:243:17`.

## Crate change

`SnapshotStore::epoch_profiles` in `src/node115-staking` keyed its result by
validator key, so it refused repeated keys and ordered rows by key. It now
returns a set of (stake, signer, second address) rows and refuses a repeated
row, as the node does. It still returns an error where the node panics.

## Not claimed

- Functions marked "contract" in `verify.py` are opaque, with placeholder
  bodies. How `0x3bcb550` derives each validator's stake is not examined here.
- For a missing snapshot the quorum check writes only the status word `0x9b`;
  the profile set also writes a zero second word. The probe uses two error
  types for this. The reason is unknown.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-5/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_5 -v
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml
```

`--static` skips the rebuild and checks the saved bodies. Both modes check the
source locations, assertion text and pointer slots, and reject every
single-byte change outside relocations and every wrong destination. The full
mode also rejects thirteen source edits.
