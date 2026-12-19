# RE-008 #3928: does the reward-delegation loop 0x3c37ae0 match `delegate_rewards`, end to end from 0x422abf0?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`rewards.rs`
  `DelegationState::delegate_rewards`, `delegation.rs` `delegate_or_undelegate_at`; new test
  `tests/reward_delegation_body_115.rs`; no model change).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `7278bdc256` (the lane base when the table was derived). No reference source was used.
- Claim status: the FDE extents, entry ABI, slot targets, local-map layouts and every result, per-row status,
  reward row and post-state in `vectors.tsv` are **observations** from interpreting target bytes with
  `tools/x86_115.py`. Field roles are **inferences** carried from the packets named below: the `+0x10`,
  `+0xd0`, `+0xf0`, `+0x110`, `+0x228`, `+0x268`, `+0x288` layouts (`RE-010-node115-delegate-refusal-frontier`,
  `RE-010-node115-delegate-commit`), the `+0x48`/`+0x88`/`+0x208` fields (`RE-008-i3928-reward-distribution-emulation`).
- Scope included:
  - the loop `0x3c37ae0..0x3c38360` (2,176 B, exact FDE) from its entry, 40 cases;
  - `0x3c34fd0..0x3c35a0e` (exact FDE), reached through slot `0x64e7e70` once per row, in mode 2 with the
    no-lockup byte set, executed on target bytes with every callee it reaches (front searches, history lookup
    `0x3be6f50`, `+0x228` entry `0x3cd7640`, commit `0x4221f40`, active add `0x4225a30`, entry/or_default pairs,
    ring inserts, wrap copies and growth, error drop `0x42320d0`);
  - the local `(user, flag) -> u64` map: ring search `0x45539a0`, entry `0x3f174c0`, ring insert `0x4548510`, its
    growth `0x455dad0`/`0x43bbe20` and wrap copy `0x4571c90`, the ring-to-B-tree conversion `0x388b2b0`
    (`0x3dcad40`, sort `0x3701250` -> `0x3e24300`, bulk build `0x3542b60`) and the B-tree insert
    `0x370f880` -> `0x34fea50`;
  - 20 end-to-end cases that start at the distribution body `0x422abf0` (its 13 callees as in the distribution
    packet) and run `0x3c37ae0` and `0x3c34fd0` on target bytes instead of the stub that packet used;
  - `+0x228` as a B-tree in 8 of those cases (5 direct, 3 end to end): tree search `0x3900830`, demotion
    `0x3dd3f30`/`0x3904b80` inside `0x3cd7640`, tree insert `0x370dea0` -> `0x34b4300`.
  - 55 of the 58 listed callees are entered (`emulate.py` `REAL`); the three chrono helpers `0x15ed960`,
    `0x162a9a0`, `0x16290d0` are reached only under the `lockup_requested` byte control, because `0x3c37ae0`
    always delegates without lockup.
- Stubs (contracts only): allocator, deallocator (records the freed size), memcmp/memmove/memcpy; the qty
  overflow recorder `0x4524e40` (slot `0x64e4ea8`, records `(kind, location)`); for the e2e rows the clock
  `0x5c842e0`/`0x5c84210` and the metrics histogram `0x3704070`/`0x1547530` of `0x422abf0`, as in that packet.
- Packet-local decoding: none new; the e2e rows reuse the distribution packet's `LOCAL_ROWS` (the 32-bit
  `cvtsi2sdl` and byte `lock cmpxchg` of its metrics tail). The shared tool is not changed.
- Scope excluded: B-tree forms of the other state maps (`+0x10`, `+0x110`, `+0x208`, inner maps), the B-tree-to-ring
  branch at the top of each iteration, undelegate modes, unwind paths, byte identity.

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-reward-delegation-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, run 11 byte-patch controls (~15 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test reward_delegation_body_115
sh $p/mutants.sh                    # 8 Rust model mutants must fail that test (compile errors do not count)
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` imports `../RE-008-i3928-jailing-body-emulation/emulate.py` (time codec, rings, bump allocator)
and `../RE-008-i3928-reward-distribution-emulation/emulate.py` (the `0x422abf0` harness), both pinned by their
own MANIFESTs. `offline.log` holds the output of these commands.

## Evidence

Entry ABI of `0x3c37ae0` as executed: `rdi` output (32-byte L1Map), `rsi` staking state, `edx` chain (low
byte stored into every argument block at `0x3c3817c`), `rcx` a context whose 12 bytes at `+0x60` (`0x3c37b05`,
`0x3c37b0f`) become the `now` of every call, `r8` a `Vec` of 56-byte rows taken by value and freed at
`0x3c382bb` (`cap * 0x38`). In the e2e rows `rcx` is the fourth word of `0x422abf0`'s argument block; the
harness puts the same time there and behind the block's `now` pointer (fixture assumption).

Observed order, per row (`0x3c37b9a..0x3c3827e`):

1. Iteration ends at the last row or at a row whose byte `+0x30` is 2 (`0x3c37b9e`); later rows are ignored
   but the whole vector is freed. Any other byte is a row; its low bit is the key flag (`0x3c37bed`), so byte 3
   keys as flag 1 (`terminator_flag_3`). `0x422abf0` writes only 0 and 1.
2. The local map is searched with key `(user, flag)` (21 bytes, `0x45539a0`). A missing key in a ring of more
   than 63 rows (`0x3c37d90`) converts the ring to a B-tree first (`0x388b2b0`): 64 distinct keys stay a ring,
   the 65th makes a B-tree (`sixty_five_keys_btree`, `ninety_keys_btree`; result word 0 =
   `0x8000000000000000`, keys at node `+0x64` stride 21, values at `+8`, length at `+0x62`, edges at `+0x150`).
   The B-tree-to-ring branch (`0x3c37bfd..0x3c37c0f`, B-tree with fewer than 32 keys) cannot be taken inside one
   call because the map only grows; it is not executed.
3. `0x3f174c0` returns the value slot (vacant: inserted as 0, `0x3f1750e`), and the row amount is added
   **before** delegating (`0x3c3816c`). On carry the recorder is called with `l1/src/qtys/mod.rs:835`
   (`0x3c38287`) and the total becomes `u64::MAX` (`0x3c3829f`).
4. The argument block is mode 2 (`0x3c381d1`), no-lockup byte 1 (`0x3c381da`), amount, `now`, user,
   validator, chain; `0x3c34fd0` is called through `0x64e7e70` (`0x3c381ef`). Status `0x1a2` continues at
   `0x3c37b80`; any other status record is copied out and dropped by `0x3d08df0` (`0x3c38274`), and the loop
   continues. A refused amount stays in the returned total and is not retried.

373 delegation calls were executed: `0x1a2` x318, `0x10b` x41, `0x10c` x5, `0x95` x7, `0x9b` x2.
Per-row statuses are read at `0x3c381f5` (the `cmpw $0x1a2,0x140(%rsp)` after the call).

Direct cases (35 ring-shaped, 5 with a B-tree `+0x228`) cover: empty input with and without capacity, the end
marker first and mid-vector, byte 3,
one user with both flags, a repeated key, a key sum that carries, reverse key order (ring inserts in the
middle and growth of the `+0xf0` ring), zero amounts (a `+0x228` row and a delegation of 0 are created),
insufficient balance, pending withdrawals, a user with no balance row, unknown validator, missing `+0x288`
row, runtime-disabled and profile-disabled validators (no-lockup bypasses only the profile flag), no history
round, an older round, a record from a previous epoch, new `+0xf0`/`+0x110` rows, an existing lock kept, three
chains, active-stake overflow (`0xc3` dropped), saturating delegation totals, a whole-balance delegation, a
validator delegating its own commission, and 33, 64, 65 and 90 distinct keys.

End-to-end cases (20, entry `0x422abf0`; 3 with a B-tree `+0x228`) observed:

- the rows `0x422abf0` builds (commission `(raw, v, v, 0)`, payouts `(amount, u, v, 1)`) reach `0x3c37ae0`
  unchanged with the state, the chain byte and the context; each amount the distribution credited to `+0x228`
  is delegated straight back to the validator, so a successful row leaves the balance where it was before the
  distribution;
- the long-term-lockup bonus is part of the row and is delegated too (`e2e_lockup_bonus`: row 810,000 =
  540,000 + 270,000 from the reserve), and the balance row keeps its lockup end while its amount returns to 0;
- an inactive validator (`0x95`) or a runtime-disabled one (`0x10c`) leaves every reward liquid; a
  profile-disabled validator does not block (`0x3c35189`); pending withdrawals block only the affected row
  (`0x10b`); an active-stake overflow drops `0xc3` once per row and commits the rest;
- no history round or no reserve: `0x8000000000000001`, `0x3c37ae0` is not called; a validator without a
  profile: `0x3c37ae0` is called with no rows and returns an empty ring.

`+0x228` as a B-tree (header word 0 `0x8000000000000000`, root, height, length; nodes: parent `+0`, values
`+8` stride 0x18, keys `+0x110` stride 0x14, parent index `+0x1ec`, length `+0x1ee`, edges `+0x1f0`; leaf 0x1f0 B
and internal 0x250 B, from `0x3900830`, `0x370dea0`, `0x34b4300`):

- `0x3c34fd0` searches it with `0x3900830` (`0x3c35640`) and then calls the entry `0x3cd7640` (`0x3c358ad`),
  which demotes a tree of fewer than 32 rows to a ring before inserting (`0x3cd766d`; `bal_tree_small`,
  `e2e_bal_tree_small`, where `0x422abf0`'s own `+0x228` entry call `0x3cd7640` comes first). A refusal before the
  entry (`0x95`) leaves the small tree a tree (`bal_tree_small_refused`).
- 32 or more rows stay a tree; new users are inserted into it with leaf splits (`bal_tree_large_new_rows`, 14
  new rows into a 33-row height-1 tree). Amounts, lockups and refusals match the ring cases.

Byte-patch controls (11/11 detected; rows changed): end marker 2 -> 3 `0x3c37b9f` (3), key flag mask 1 -> 3
`0x3c37bee` (1), B-tree threshold `0x3f` -> `0x40` `0x3c37d95` (1), key sum `add` -> `sub` `0x3c3816d` (52),
carry result `u64::MAX` -> `0x00ffffff` `0x3c3829b` (1), mode 2 -> 1 `0x3c381d6` (51), no-lockup byte 1 -> 0
`0x3c381de` (47), no-lockup skip inverted in `0x3c34fd0` `0x3c3518a` (2), no-lockup test inverted in
`0x4221f40` `0x42220d5` (37), delegator row flag 1 -> 0 in `0x422abf0` `0x422b686` (16), demotion threshold
32 -> 0 in `0x3cd7640` `0x3cd7670` (2).

`emulate.py` also checks the exact FDEs of the loop, `0x3c34fd0` and every listed callee, the RELATIVE
targets of slots `0x64e7e70`, `0x64eac80`, `0x64ea7f0`, `0x64eabf0`, `0x64e9488`, `0x64e4ea8`, `0x64df4a0`,
`0x64df480`, and that each control byte is the target's. 283 of the loop's 411 instructions and 223 of
`0x3c34fd0`'s 547 execute (the rest is unwind, the B-tree-to-ring branch and the undelegate modes).

## Implementation and comparison

No model change was needed. `tests/reward_delegation_body_115.rs` builds a `DelegationState` from each row's
inputs (`+0x288` rows give `ValidatorDelegationInfo`, a missing `+0xd0` row reads as an enabled profile, as in
`delegate_refusal_frontier.rs`), resolves the round with `StakeHistory::resolve` and:

- direct rows: decodes the 56-byte rows as `0x3c37ae0` does (stop at byte 2, flag = low bit) and runs
  `delegate_rewards`; e2e rows: runs `StagedRewardState::distribute_staged_rewards`, copies the credited
  `+0x228` amounts into `user_balances` (the two models keep separate copies of `+0x228` and `+0x110`; this
  glue is the test's), and runs `delegate_rewards` on the returned rows;
- compares the returned totals (shape `btree` exactly when more than 64 keys), the per-row statuses (each row
  replayed through `delegate_or_undelegate_at` on a copy, which must end equal to the `delegate_rewards`
  state), the rows (e2e), and the post-state: active stakes, balances with lockups, `+0xf0` delegations with
  locked-until times, `+0x110` totals and records, staged map and reserve (e2e), distribution notes and `0xc3`
  drops (`add_overflow_alerts` plus the distribution's reserve overflow).

All 60 rows agree. The `shape228` field (rows with a B-tree `+0x228` input) is the container shape after
the call; the model's `BTreeMap` has none, so the test drops it after checking it names a shape. Not compared: the saturation reports of the delegation commit and of the key sum
(`key_sum_overflows`, `delegation_saturates`; the model keeps no count of them, as in
`RE-010-node115-delegate-commit`); the test requires those two rows to carry notes and strips only that field.

`mutants.sh` makes eight changes and the test fails on each (a mutant that does not compile counts as a
failure of the script): key without flag, wrapping key sum, key total overwritten, lockup requested,
profile flag not bypassed, debit skipped, active overflow saturating, no-lockup row relocked.

## Results and limitations

- 60 emulated cases (40 from `0x3c37ae0`, 20 from `0x422abf0`; 8 with a B-tree `+0x228`), 373 delegation
  calls through `0x3c34fd0` on target bytes, 11/11 byte controls, 8/8 Rust mutants killed, 60/60 rows match
  the landed model. No progress
  gate is requested and no byte window is added.
- With this packet the reward path `0x422abf0` -> `0x3c37ae0` -> `0x3c34fd0` -> `0x4221f40`/`0x4225a30` runs on
  target bytes end to end, with `+0x228` as a ring or a B-tree.
- Not executed: B-tree forms of the other state maps (`+0x208` through `0x3905690`, `+0x10`, `+0x110` and the
  inner maps), promotion of a `+0x228` ring past its threshold, the B-tree-to-ring branch of the local map, unwind paths. The qty
  reports of the delegation commit are recorded but not modelled.
- Next question: run the chain with a B-tree `+0x208` staged map (dying iterator `0x3905690`) and B-tree
  `+0x110` delegator maps, the remaining container forms `0x422abf0` reads.
