# RE-012 #11358: how #115 reads five address-keyed maps of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_maps.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 19, 21, 34, 40 and 49, the map it builds, and the error it
  returns otherwise. Excluded: the Exchange sequence (array record) form, the
  `expected ...` text of errors, the rmp_serde depth budget, the tree form
  other code may turn these maps into, and byte identity of any function.

Follows [`RE-012-i11358-state-file-small-records`](../RE-012-i11358-state-file-small-records/README.md)
and reuses its harness. Static only: the target was not executed. No #115
state file was used (a real one needs a paid dataset sync, which is not
authorized).

## Observed in the target

1. Jump table `0x655820` sends the fields to these arms. Each calls one reader
   and copies a 32-byte ring (capacity, pointer, head, length) twice.

   | Field | Arm | Reader | Frame slots | Row bytes, value offset |
   | --- | --- | --- | --- | --- |
   | 19 `user_to_display_name` | `0x2fd91db` | `0x330d750` | `+0x920`, `+0x1a0` | 48, 24 |
   | 21 `user_to_scheduled_cancel` | `0x2fd8b4d` | `0x336ff60` | `+0x680`, `+0x1c0` | 48, 24 |
   | 34 `user_to_evm_state` | `0x2fd7e68` | `0x3366c00` | `+0x6c0`, `+0x1e0` | 56, 24 |
   | 40 `staking_link_tracker` | `0x2fd8362` | `0x3352840` | `+0x9e0`, `+0x260` | 41, 20 |
   | 49 `user_to_evm_to_l1_wei_remaining` | `0x2fd8289` | `0x31e03e0` | `+0xa40`, `+0x3e0` | 32, 24 |

   The row sizes and value offsets agree with the checkpoint-root readers in
   `src/hl-node/src/checkpoint_root/ring_maps.rs`, which were recovered from
   the hashing side.

2. Interpreting `0x2fd7260` on 3,060 encodings (527 accepted) gives, for every
   map:
   - A MessagePack map, or an array of two-element `[address, value]` arrays,
     in any order. The rows are sorted by address.
   - An address given twice (also in two spellings) is `duplicate key`. This
     is found after the sort, so an error in a later entry is reported first.
   - Keys use the `User` reader `0x32e36c0` of the small-records packet.
   - An empty bin is an empty map; any other bin is refused at its first byte.
3. The values:
   - `user_to_display_name`: a str, or a bin that is UTF-8 (else
     `invalid value: byte array`). An empty name is accepted.
   - `user_to_scheduled_cancel`: `struct ScheduledCancel` with `t` (nil or a
     time) and `n` (unsigned). Both have defaults (none, 0), also when an
     array ends early.
   - `user_to_evm_state`: `struct EvmUserState` with, in order, `g` and `t`
     (unsigned), `b` (bool) and `T` (a time). All have defaults: 0, 0, false
     and 1970-01-01T00:00:00.
   - `staking_link_tracker`: a struct with the one field
     `user_to_staking_link2`, defaulted to an empty map. Its values are
     `enum StakingLink` with variants `Requested`, `TradingUser` and
     `StakingUser` (table `0x6491e68`), as a one-entry map from the name or
     index to a struct with one required address: `staking_user` for the first
     two, `trading_user` for the third. A bare variant name or index is
     `invalid type: unit variant`. The stored row is a tag byte (0, 1, 2) and
     the 20 address bytes.
   - `user_to_evm_to_l1_wei_remaining`: a `Wei` (reader `0x2f782f0`).

## Inferred

- What the one-letter names `t`, `n`, `g`, `b` and `T` stand for is not
  established.
- An older state file with a differently named field in place of
  `user_to_staking_link2` is read as an empty tracker, because unknown keys
  are ignored. Such a file was not seen.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence reader, the depth
budget of skipped nested values, and the 21 other Exchange child codecs.

## Implementation

- `node115_abci::state::state_maps`: `UserMaps`, `read_user_maps`; the maps are
  `BTreeMap<User, _>`.
- Corrections to the small-records and gas auction code, each interpreted here
  (`EARLIER` in verify.py and the last test in `tests/state_maps.rs`):
  - An ext in place of a `User` whose type byte is negative is
    `invalid value: integer -n`; the type is read as the first integer.
  - A str, bin, map or ext in place of a `Wei` or `UsdcNtl` is read before it
    is refused, so bad UTF-8 or a cut body is reported as such. Field 26 (`Ntl`,
    in `state_scalars`) behaves the same in #115 but still reports
    `invalid_type:str` for a str that is not UTF-8.
- `hl-node check-reachability <file>.rmp` now ends its summary with `maps=N/5`
  or `maps=refused:<field>:<code>`. It still exits 4. It reads 37 of the 58
  Exchange values.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the five
  jump-table entries and reader calls, the inner names, the variant table and
  the error templates; reruns the 3,060 interpretations, reads each map back
  from its ring and requires strict address order; and requires
  [records.tsv](records.tsv) to equal them. Five controls are each caught: the
  field-34 Err test `cmp $1` -> `$2`, the key `user_to_display_namE`, the
  equal-address test at `0x3cbf866` `jne` -> `jmp`, the length test of
  `user_to_staking_link2` `$21` -> `$20`, and a records row with another
  variant.
- Test results: `src/node115-abci/tests/state_maps.rs` (4 tests, all 3,060
  records) and `src/hl-node/tests/abci_state_file.rs` (10 tests, one new). See
  [offline.log](offline.log), which also lists nine source mutations.
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-address-maps
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_maps --test state_records --test state_guards --test state_gas_auctions --test state_scalars --test state_times
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: the same for `oh` (52) and `reserve_accumulators` (36), whose stored
layouts are in `checkpoint_root/`.
