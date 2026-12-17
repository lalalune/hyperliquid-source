# RE-008: node #115 staking identity, batch 17

One function of `l1/src/exchange/stake_requirement.rs`, rebuilt from independent
Rust and compared with node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run.

| Function | FDE extent | Size | Relocations | Bytes equal outside relocations |
| --- | --- | --- | --- | --- |
| `category_count` | `0x2c58c70..0x2c59351` | 1761 | 23 | 1669/1669 |

The name is ours. Relocation bytes are masked, and each target destination is
checked separately. The linked bytes are not claimed equal. The jump table at
`0x60aeec` and the latest time are compared byte for byte.

## Observations

The function returns how many items of one category count towards a user's stake
requirement:

| Category | Count |
| --- | --- |
| 0 | sum over the perp dex list, done in `0x292deb0` |
| 1 | the user's spot quote tokens that pass the test below |
| 2 | 1 if the user has a row in the map at `+0x3968` |
| 3 | 1 if `0x420e470` returns success for the user |

- A token counts if its value in the map at `+0x378` is zero, or it has no time in
  the map at `+0x358`, or the current time is at most that time plus 183 days.
  A token missing from the first map goes on to the time test.
- The value at `+0x378` is compared with zero. A Rust `bool` there compiles to
  different code in this source, so it is probably an enum or an integer. Its
  other values are not told apart here.

`src/exchange/src/stake_requirement.rs` already implements these rules, with the
same 183 days and the same inclusive limit. It needed no change. It holds the
`+0x378` value as a `bool`, which gives the same counts.

## Not claimed

- Functions marked "contract" in `probe.rs` have opaque or stand-in bodies, and
  get no credit here. They include the per-dex rule, which tokens belong to the
  user, and the outcome deployer check.
- `gap3` in `probe.rs` holds a `Cell`. The node reloads fields inside the loop,
  which fits a struct with interior mutability, but the real field is unknown.
- `keep_total` only keeps the sum routine out of line.
- The original source text, types and field names remain unknown. Issue #3928
  and the component gates stay open.

## Reproduction

Needs the node artifact and rustc 1.95.0.

```bash
python3 -B research/work-items/RE-008-node115-staking-identity-batch-17/verify.py
python3 -B -m unittest tests.test_node115_staking_identity_batch_17 -v
```

`--static` skips the rebuild and checks the saved bodies. Both modes reject
every single-byte change outside relocations and every wrong destination. The
full mode also rejects 13 source edits.
