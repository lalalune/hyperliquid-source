# RE-008: which keys do the node #115 staking state decoders accept, and in what field order?

- Component ID: `staking`
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: independent Rust in `src/node115-staking-field-visitors`
  (no upstream source; serde's derive output shape is public knowledge)
- Claim status: observation for the byte comparison and the field names, order, aliases and
  ignore slot; inference for the record names of `CStaking` and `EpochTracker` (see Evidence)
- Scope included: the serde field-identifier visitors (map key to field selector) of 14
  staking state records, 60 complete `.text` FDEs, 37,422 bytes.
- Scope excluded: the `visit_seq`/`visit_map` bodies that consume the selected fields, the
  field value types, every staking state transition. No gate is requested.

## Reproduce

```sh
(cd research/work-items/RE-008-node115-staking-state-field-visitors && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-node115-staking-state-field-visitors/verify.py --self-test
python3 -m unittest tests.test_node115_staking_field_visitors -v
cargo test --offline --locked --manifest-path src/node115-staking-field-visitors/Cargo.toml
```

`verify.py` needs `rustc 1.95.0 (59807616e 2026-04-14)` through `rustc +1.95.0` and Python 3
(standard library only). It compiles `src/node115-staking-field-visitors/src/lib.rs` with
`--edition=2021 --crate-type=lib -C opt-level=3 -C overflow-checks=on -C relocation-model=pic
-C lto=off --emit=obj` into a temporary directory and reads the target statically. Nothing
is executed from the captured binary; there are no network or file side effects outside the
temporary directory (`--write` rewrites `windows.json`, `bodies.bin` and `comparison.txt`).

## Evidence

Coordinates are ELF virtual addresses. Every window is one complete `.eh_frame` FDE; the
extent is taken from the FDE that `.eh_frame_hdr` lists for the start address.

| Record | Keys in field order (index) | Target FDE starts | Bytes each |
| --- | --- | --- | ---: |
| `CStaking` text key, MessagePack layout | `stakes`(0) `allowed_validators` `allow_all_validators` `broadcasters` `validator_to_profile` `delegations` `proposals` `stakes_decay_bucket_guard` `jailed_signers` `jvt` `jail_until` `signer_to_last_manual_unjail_time` `retired_signers` `native_token_reserve` `stage_reward_bucket_guard` `validator_to_staged_rewards` `distribute_reward_bucket_guard` `user_states` `pending_withdrawals` `self_delegation_requirement` `disabled_validators` `disabled_node_ips` `validator_to_state` `lsc` `gms` `vms`(25) | `0x2ba7e90` `0x3bd5600` `0x5474570` | 1,268 |
| `CStaking` text key, JSON layout | same | `0x2ba7990` `0x3bd5b00` | 1,268 |
| `CStaking` raw-bytes key | same | `0x2ba6950` `0x3bd45c0` `0x5473530` | 4,147 |
| `Staking` raw-bytes key | `epoch_states` `active_epoch` `cur_epoch_state` `cur_epoch` `epoch_duration_seconds` `allowed_validators` | `0x2740bd0` `0x3658270` `0x51707f0` | 871 |
| `Proposal` text key, MessagePack / JSON | `title` `description` `end` `votes` `proposer` `quorum` `category` | `0x23c06c0` `0x3bd6450` `0x4d699c0` / `0x23c07c0` `0x3bd6350` | 249 |
| `Proposal` raw-bytes key | same | `0x1838d80` `0x2fbf030` `0x4811260` | 469 |
| `CValidatorProfile` text key, MessagePack / JSON | `node_ip` `name` `description` `delegations_disabled` `commission_bps` `signer` | `0x21d4f80` `0x3b55220` `0x57a3b40` / `0x21d5080` `0x3b55320` | 253 |
| `CValidatorProfile` raw-bytes key | same | `0x1864500` `0x2feb880` `0x4838680` | 603 |
| `EpochTracker` text key | `epoch_values` `current` `period` `n_keep` `current_round` | `0x1837000` `0x2fbcf90` `0x480f410` | 209 |
| `EpochTracker` raw-bytes key | same | `0x1836e50` `0x2fbcde0` `0x480f260` | 421 |
| `CValidatorState` raw-bytes key | `register_time` `last_signer_change_time` `delegations_blocked` | `0x183f640` `0x2fc5d80` `0x4817080` | 518 |
| `EpochState` raw-bytes key | `validator_states` `start_time` | `0x1808c50` `0x2f8d5c0` `0x47e0300` | 217 |
| `ValidatorState` (2 fields) raw-bytes key | `total_delegated` `delegator_to_epoch_delegation` | `0x18417e0` `0x2fc8260` `0x4819460` | 393 |
| `ValidatorState` (3 fields) raw-bytes key | `delegations` `hot_user` `cold_user` | `0x180c6c0` `0x2f91470` `0x47e3e70` | 245 |
| `EpochDelegation` raw-bytes key | `c`=`current`(0) `m`=`lazy_min`(1) `e`=`lazy_epoch_round`(2) | `0x1842e30` `0x2fc9a90` `0x481ad90` | 333 |
| `CValidatorStakes` raw-bytes key | `max_n_validators` `validator_to_stake` `hv` | `0x1864110` `0x2feb490` `0x4838290` | 329 |
| `PendingWithdrawals` raw-bytes key | `queue` `user_to_total_withdrawal` | `0x1864f00` `0x2fec280` `0x4839210` | 239 |
| `RetiredSigner` raw-bytes key | `validator` `last_epoch_round` | `0x183d6d0` `0x2fc4430` `0x48157b0` | 203 |
| `Delegations` raw-bytes key | `user_to_delegations` `validator_to_state` | `0x183f850` `0x2fc5f90` `0x4817290` | 327 |

Observations:

- Every matcher returns `Ok(field index)`; an unrecognised key returns the index one past the
  last field (serde's ignore slot), so unknown keys are skipped, not rejected.
- The `Ok` tag byte is 9 in the instances reached from the MessagePack decoder and 0 in the
  instances reached from the JSON decoder; the code is otherwise identical.
- `CStaking` has a `user_states` key at index 17 between `distribute_reward_bucket_guard` and
  `pending_withdrawals`; `EpochDelegation` accepts a one-letter key and a long alias per field.
- The private raw-bytes matchers compare the key length as a 32-bit value, consistent with a
  length that reaches them only from the 32-bit MessagePack length prefix.
- Record names: 46 of the 60 windows have a direct caller FDE that loads the serde string
  `struct <Name> with <n> elements` for the named record (`direct_callers` in `windows.json`,
  `called from` lines in `comparison.txt`). The 8 `CStaking` and 6 `EpochTracker` windows have
  direct callers that carry no such string; those two names are inferred from the key sets
  (the `CStaking` keys are the fields the existing staking packets describe) and from the
  existing registry entries for the `CStaking`/`EpochTracker` `expecting` functions.
  `PendingWithdrawals` is taken as the staking queue because its keys sit in `.rodata`
  directly after the `CValidatorProfile` keys and beside `CWithdrawal` (`0x5cb5cc`, `0x5f7202`).

Analysis was complete for the listed FDEs and limited to them. Candidates were found by a
static scan of uncovered leaf FDEs for the field-visitor shape; the scan is not part of the
packet and is not a census of all staking functions.

## Implementation and comparison

- Rust: `src/node115-staking-field-visitors/src/lib.rs` (`Cargo.lock` present, no dependencies).
  One macro expands, per record, the text-key and raw-bytes matchers in an externally
  reachable form (`visit_*`) and a form private to one decoder (`local_*` behind `key_from_*`).
  21 of the expanded functions have target instances (listed in `verify.py::PLAN`); the other
  expanded forms have none and are not claimed.
- Comparison: `tools/byte_progress.py::compare` with the object's own relocation rows
  (`R_X86_64_PC32` 2, `PLT32` 4, `GOTPCREL` 9). Raw output: `comparison.txt`.
- Relocation closure: each masked four-byte field is resolved on both sides and the referenced
  data compared: 16-byte compare constants, the 33-byte key handed to `bcmp`, jump-table block
  offsets, and the dynamic symbol name behind the `bcmp` GOT slot (`0x64df9f8`).
- Two builds: `verify.py` without `--write` rebuilds and requires `bodies.bin`, `windows.json`
  and `comparison.txt` to be reproduced byte for byte.
- Negative controls (`--self-test`, all rejected): one changed non-relocation byte; a shortened
  body; the same matcher with the other error layout; a matcher of another two-field record;
  a changed compare constant behind an unchanged relocation field; a non-FDE start address.
- Behaviour tests: `cargo test` checks every key against its index through all seven entry
  points, near-miss keys, the ignore slot and an out-of-range length prefix. These are
  self-derived and are not target equivalence; the byte comparison is.

## Results and limitations

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs) | 60 |
| Bytes compared | 37,422 |
| Raw-equal bytes | 36,671 |
| Raw-equal windows | 0 |
| Relocation-qualified windows | 60 / 60 |
| Non-relocation byte differences | 0 |
| Relocation fields resolved with equal referenced data | 189 / 189 |
| Windows with a direct caller naming the record | 46 / 60 |
| Unmatched or extent-mismatched windows | 0 |

- No window is raw-equal: each contains at least one PC-relative field whose value depends on
  link layout.
- `bcmp` itself is compared by dynamic symbol name only.
- The text-key matchers of the smaller records and of `Staking` have no standalone FDE (they
  are inlined into their callers) and are not covered. Deserializer bodies, serializers and all
  staking logic remain open; `identity` stays false.
- Next question: which FDEs are the `visit_map`/`visit_seq` bodies that call these matchers
  (the direct callers listed in `windows.json`, 1.9 to 12.8 KB each), and what field value
  types do they decode?
