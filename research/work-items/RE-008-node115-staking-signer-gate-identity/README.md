# RE-008 #3928: validator signer gate, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `is_validator_signer` | `0x3c3b2b0..0x3c3b783` | 1235 | 20 |

`records.json` holds the byte counts. All bytes outside relocations are equal, and each
relocation's target destination is checked separately. The CFI and the 40-byte exception table
are equal. The linked bytes are not claimed equal. Names are ours. This function had no
registered window before.

## Behavior

`fn(state, flag, signer) -> bool`:

- `allow_all_validators` (`+0x35c`) set: look up the stake history row for the round at `+0x80`,
  or use the live row at `+0` if there is none. Pass it to `0x4224b30` with the flag, and report
  whether the returned map of signers holds `signer`.
- Otherwise: walk `allowed_validators` (`+0x2d8`), look each one up in the profiles (`+0xd0`),
  and report whether any profile's signer equals `signer`. A validator without a profile is
  skipped.

[An earlier packet](../RE-008-node115-staking-crate-map/history-signer-admission/) established
this and `StakingView::contains_signer` already implements it, so `src/` needed no change. Its
candidate was 1527 bytes against 1235.

## New binary facts

- The profile lookup returns a `Result` with refusal `0x95`. The refusal is built before the
  lookup is tested and dropped on every path, including hits.
- The refusal type is 0x70 bytes and 16-byte aligned: both of its stack slots are 16-aligned
  (`+0x80`, `+0xf0`). With 8-byte alignment every slot above them moves by 8.
- A successful signer is compared in place inside the `Result`, at offset 2 after the `u16` code.

## What made it match

- `L1Map::contains_key` has no `#[inline]` and is compiled in another codegen unit. The ring
  search it calls is then opaque to this function, which gives the cleanup pad at `0x3c3b765`.
- `BTreeMap::drop` for the signer map must share a unit with `deallocating_next`. Its body is
  then too large to import, so the map is reloaded after the search, as in the node.

## Same build

These callees also match outside relocations: the set iterator `0x37c5980` (534 bytes), the ring
searches `0x4553fd0` (459) and `0x4554cb0` (455), and the map's drop glue `0x3cf03e0` (39). They
have windows already and get no new credit here.

## Not claimed

- `history_row` is a stand-in here; [its own packet](../RE-008-node115-staking-history-row-identity/)
  rebuilds `0x3be6f50`. `eligible_signers` (`0x4224b30`) is only declared.
- `Status` is a stand-in. Its payload variants are invented, so its drop does not match
  `0x3d08df0`. `BTreeMap::drop` in this build does not match `0x392cc20`.
- `users`, `rings` and the `weight!` functions are scaffolding that sets the codegen-unit split.
  Other splits give other bytes. The original's unit layout is unknown.
- `unknown_*` fields and all original names.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-signer-gate-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_signer_gate_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice and also rejects six source edits.
