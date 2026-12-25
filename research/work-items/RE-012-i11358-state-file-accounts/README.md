# RE-012 #11358: how #115 reads four account fields of a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_accounts.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the values #115's MessagePack map reader `0x2fd7260` accepts for
  `Exchange` fields 3, 6, 18 and 48, what it stores, and the error it returns
  otherwise. Excluded: the Exchange sequence (array record) form, the
  `expected ...` text of errors, the rmp_serde depth budget, the hash values
  and table layout of the indexed maps, and byte identity of any function.

Follows [`RE-012-i11358-state-file-trackers`](../RE-012-i11358-state-file-trackers/README.md)
and reuses its harness. Static only: the target was not executed. No #115
state file was used (a real one needs a paid dataset sync, which is not
authorized).

## Observed in the target

1. Jump table `0x655820` sends the fields to these arms.

   | Field | Arm | Reader | Stored at |
   | --- | --- | --- | --- |
   | 3 `agent_tracker` | `0x2fd86fd` | `0x315a860` | `+0x4478`, five 72-byte maps |
   | 6 `sub_account_tracker` | `0x2fd8c4b` | `0x318db60` | `+0x3cf8`, two 72-byte maps |
   | 18 `spot_twap_tracker` | `0x2fd8d1d` | `0x3235f10` | `+0x1c60` heap, `+0x1c78` and `+0x1c98` rings |
   | 48 `validator_l1_stream_tracker` | `0x2fd80bc` | `0x3387290` | `+0x5c0` optional number, `+0x5d0` ring, `+0x5f0` guard |

   The row layouts agree with the checkpoint-root readers `agent_tracker.rs`,
   `sub_accounts.rs` and `spot_twap.rs` in `src/hl-node/src/checkpoint_root/`,
   which were recovered from the hashing side and had no field names.

2. The seven maps of fields 3 and 6 are read only from an array of
   `[address, value]` pairs; a MessagePack map is refused as `invalid type:
   map`. Rows stay in file order. A repeated address is `duplicate key`
   where it occurs, before the next pair is read. (The maps of the earlier
   packets, and both levels of field 18, are read to the end first.)

3. The types, with fields in array order (second names after a slash):
   - `struct AgentTracker { user_to_main_agent, user_to_extra_agents,
     agent_to_user, address_to_nonce_set, user_to_pending_agent_removals }`.
     `user_to_main_agent` and `agent_to_user` are required; the others are empty
     when left out. A main agent is `{ v/validUntil, a/address }`, an extra
     agent `{ n/name, v/validUntil, a/address }`. `v` may be nil or left out,
     and a name that is left out is empty.
   - A nonce set has to be strictly increasing. Otherwise #115 does not return
     an error: it panics with `nonce invariant` (`l1/src/nonce_set.rs:141:13`,
     call at `0x4227e57`). A state file with a repeated or falling nonce stops
     the node.
   - Pending removals are a set of `[address, time]` pairs, so one address may
     occur with two times. The set is ordered by address, then time.
   - `struct SubAccountTracker { user_to_sub_accounts, sub_account_to_master }`,
     both required. A sub-account is `{ n/name, s/sub_account_user, m/master }`,
     all required. The reader does not compare the two maps.
   - `spot_twap_tracker`: `{ running_heap, user_to_id_to_state,
     user_to_id_to_waiting }`; the last one is empty when left out. The heap is a list of `struct
     TwapHeapKey { next_slice_time, user, twap_id }`, pushed one by one into a
     binary heap that has the smallest key first, compared by time, then
     user, then id. Its order in memory therefore depends on the file order.
     The two maps go from an address to a map from an order number to
     `{ u, s, t, n, e, E, S }` or `{ u, t: { a, p }, s, T }`, where `s` is
     `struct TwapSchedule { r, R, a, s, z, d, sp }`. A left-out `r`, `R` or
     trigger `a` is false. `sp` may be nil, and may be left out of a map only.
     `s` is `B` (variant 0) or `A` (variant 1).
   - `struct ValidatorL1StreamTracker { risk_free_rate }` with
     `risk_free_rate = { v, m, b }`: `v` a map from an address to `{ t, v }`
     (time and any number), `m` an optional number and `b` a `BucketGuard`.
     The reader does not derive `m` from `v`.

A cut number (`cc`, `cd01`) inside a value takes the bytes after it. Four such
values are accepted with bytes left over; their rows end in `+left:N`.

## Inferred

- What the one-letter names of fields 18 and 48 stand for is not established.
  Their types are: `s` a side, `z` and `e` a `Sz`, `E` a
  `UsdcNtl`, `d` a duration, `sp` and `p` a `Px`, `r`, `R` and the trigger's
  `a` flags, the others integers.

## Not recovered

The `expected ...` text of the errors, the Exchange sequence reader and the 13
other Exchange child codecs.

## Implementation

- `node115_abci::state::state_accounts`: `Accounts`, `read_accounts`.
- `GuardError::NonceInvariant` stands for the panic. The reconstruction reports
  it and does not panic.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `accounts=N/4` or `accounts=refused:<field>:<code>`. It still exits 4. It
  reads 45 of the 58 Exchange values.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the four
  jump-table entries and reader calls, the inner names, the panic text and the
  error templates; reruns the 7,921 interpretations (1,386 accepted, 7
  that panic), reads each accepted value back from the memory the reader
  built; and requires [records.tsv](records.tsv) to equal them. Six controls
  are each caught: the field-48 Err test `cmp $2` -> `$3`, the key
  `spot_twap_trackeR`, the nonce order test `jb` -> `jbe`, one character of the
  second name `validUntil`, and two changed records rows.
- Harness additions, all in `verify.py`: 46 instructions with an `fs` prefix
  (thread-local storage), which `tools/x86_115.py` does not decode, read a
  scratch block; `psllq xmm0, 0x38` at two addresses; the hash key accessor
  `0x3000c80` returns a fixed address, so hash slots differ from a real run but
  rows and outcomes do not depend on them. Without these no non-empty value of
  field 3 or 6 can be read.
- Test results: `src/node115-abci/tests/state_accounts.rs` (3 tests, all
  records) and `src/hl-node/tests/abci_state_file.rs` (one new test). See
  [offline.log](offline.log), which also lists the source mutations.
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-accounts
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_accounts --test state_trackers --test state_maps
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test abci_state_file
sha256sum -c $p/MANIFEST.sha256
```

Fields 3, 6, 18 and 48 are also decoded by `named_checkpoint_typed`
(RE-009-node115-abci-named-checkpoint), which takes only the spelling of the
#115 writer. It takes none of the 1,386 values accepted here, which are the
arrays, aliases, defaults and other spellings of the reader.
`src/node115-abci/tests/state_named_writer.rs` checks that, and that this reader
takes the two complete writer files.

No registry window, normalization mask, denominator or gate change.
