# RE-008 #3928: validator eligibility collector, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `eligible` | `0x3d5d540..0x3d5daa8` | 1,384 | 9 |

`records.json` holds the byte counts. All bytes outside relocations are equal, and each
relocation's target destination is checked separately. The linked bytes are not claimed equal.
The name is ours. This function had no registered window before.

## Behavior

The function walks `(address, stake)` rows in order, reusing their buffer for the output, and
stops once `limit` rows are kept. A row is kept when:

- the address has a validator profile, and
- it is in the exempt set, or the threshold at `+0x308` is zero, or its delegation to itself
  exists and is at least the threshold.

A kept row with nonzero stake sets the caller's flag. The selection code in
`src/node115-staking/src/snapshot.rs` already has this rule and needed no change.

## What made it match

[An earlier packet](../RE-008-staking-eligibility-3d5d540/) had 1,379 bytes against 1,384.

- The owner lookup takes its key by value from the original row, not from the unpacked copy.
- The validator is written back into the row before the result is built. This keeps the output
  tuple in its own stack slot. Returning `(validator, stake)` directly has the same size but
  a different stack layout.
- The owner lookup's tree search is a shared function; the other searches of trees are inlined.

The same build gives the four searches it calls, and all match outside their relocations:
`0x4554cb0` (455 bytes), `0x35bdfb0` (243), `0x45523a0` (509) and `0x4551930` (455).
They get no new credit here.

## Not claimed

- `has_owner`, `has_owners` and `padding` are scaffolding. They keep the tree search shared
  and set the codegen-unit split. Six units reproduce the bytes with this padding; 5 and 7 do not.
- The write-back is one source form that gives these bytes. The original's text is unknown.
- State fields other than the three used, and all original names, remain unknown.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-eligibility-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_eligibility_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice and also rejects six source edits.
