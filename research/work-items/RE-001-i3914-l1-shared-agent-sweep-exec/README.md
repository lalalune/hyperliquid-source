# RE-001 #3914: agent maintenance sweep 0x3be7fc0 executed end to end on #115 bytes, checked against `sweep_agents`

- Component ID: l1-shared (issue #3914: "Maintenance `0x3be7fc0`" and "Agent behavior vectors"). The Rust model
  is `sweep_agents` in `src/node115-agent-erase-state/tracker.rs` with `prune_nonces` in `nonce.rs`.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `a9b5a57ccc`.
- Claim status: observation for the executed results (state after the sweep, table and tree invariants, live
  allocations). The map roles are inference carried over from RE-001-agent-maintenance-3be7fc0,
  RE-001-node115-agent-erase-source/agent-sweep and RE-001-i3914-l1-shared-owner-set-exec. No gate change,
  no window registered. This is behaviour evidence only; the byte identity of `0x3be7fc0` stays open.
- Scope included: `0x3be7fc0` and every function it reaches by direct call or through the eight RELATIVE slots in
  `SLOT_REAL`, executed together (40 FDEs). These include the chrono functions behind the six-second deadline
  (`0x15ed960`, `0x162a9a0`, `0x16290d0`). Excluded: the caller `0x2bdf8f0` (only the call at `0x2be4149` through slot
  `0x64e7908` is checked), the landing-pad drops `0x3935f50`/`0x3933940` and `_Unwind_Resume`, and the allocator and
  libc (hooked). The nonce floor is passed in RDX as a value. Its derivation from the exchange clock in the caller is
  not executed here: verify.py uses the formula of `nonce.rs` (milliseconds clamped at 0, minus two days), and the
  Rust test passes the clock.

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
P=research/work-items/RE-001-i3914-l1-shared-agent-sweep-exec
python3 -B $P/verify.py > work/sweep.log; cmp work/sweep.log $P/offline.log   # about 15 s
(cd src/node115-agent-erase-state && cargo +1.95.0 test --offline --locked --features tracker --test sweep_115)
bash $P/rust_mutants.sh                                                       # caught 7 of 7
(cd $P && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates records.json and `src/node115-agent-erase-state/tests/sweep_vectors.tsv`. Without it, both are
checked for drift.

## Evidence

Arguments: RDI = tracker, RSI = the owner IndexSet built by `0x2a8ccc0` (9 words, `(hash, key)` entries of 0x20 B),
RDX = nonce floor, RCX = pointer to the 12-byte block time. Layouts are read from the passes that walk them:

| Map | Tracker offset | Entry | Entry layout |
| --- | --- | ---: | --- |
| primary | `+0x0` | 0x40 | valid_until (packed date `i32`, 0 = none; seconds; nanos), agent at +0xc, hash +0x20, owner +0x28 |
| named | `+0x48` | 0x38 | `Vec<ExtraAgent>` (cap, ptr, len), hash +0x18, owner +0x20; ExtraAgent 0x38 B = name `String`, valid_until at +0x18, agent at +0x24 |
| agent_to_user | `+0x90` | 0x30 | hash, agent +8, user +0x1c |
| nonces | `+0xd8` | 0x40 | `VecDeque<u64>` (cap, ptr, head, len), hash +0x20, key +0x28 |
| pending | `+0x120` | 0x38 | hash, `BTreeSet<([u8; 20], time)>` at +8, owner +0x20 |

Observed flow:

1. Primary pass `0x3d97a90` and named pass `0x3d97260`/closure `0x3da7d60`. A row stays only if its owner is in the
   set (`0x4716520`) and it has no valid_until or its valid_until is not before the block time. The date is compared
   signed (`setl` at `0x3d97b40`), then seconds and nanos unsigned, so equal stays. Removed agents go into two
   `BTreeSet<[u8; 20]>`. Their name buffers are freed. A named owner left with no rows is dropped. Order is kept.
2. Link pass `0x3d973d0` removes nothing. It collects `(agent, user)` pairs whose user is not in the owner set or
   whose agent was removed, into one ordered set.
3. For each pair in `(agent, user)` order, `0x3be7fc0` finds the user's pending entry (`0x3ee64f0`). If there is none,
   it appends one with an empty set (`0x3ec7f10`, which grows the entries and table when needed). It then inserts
   `(agent, deadline)` with `0x3900d60`. The deadline is the block time plus 6.0 s (literal at `0x458e08`). A leap
   second is consumed and the date carries. On overflow the 12-byte maximum at `0x4679d0` is used:
   262142-12-31 23:59:59.999999999.
4. Nonce pass `0x3ed33f0`/`0x3d97890` pops values below the floor from the front of each deque (head wraps) and drops
   rows left empty, keeping order.

Vectors: 508 cases (8 written by hand, 500 seeded). They cover:

- 610 primary and 1,148 named rows removed, 593 named owners dropped
- 525 rows whose valid_until equals the block time, 1,507 rows of owners missing from the set
- 2,226 links scheduled, 691 pending owners added
- deadlines: 149 cases cross midnight, 131 start in a leap second, 17 take the maximum fallback
- 352 nonce values pruned, 690 nonce rows dropped (including rows that were empty on input), 345 values equal to the floor

After each run verify.py checks the following:

- every map's table invariants
- tree parent links
- agent_to_user and the owner set are unchanged
- the live allocations are exactly the reachable ones (removed names, Vec buffers, temporary sets and nonce buffers freed with their sizes)
- kept deque contents

Executed 3,922 of 6,947 instructions over 40 functions. Five reached functions never ran on these inputs: the set drop
`0x392ffe0` (no pending set is dropped), the table `reserve_rehash` `0x3edbd80` and its helper `0x3ddcee0`, the
entries `grow_one` `0x43bbe90`, and the float rounding helper `0x63efe40`. See offline.log for the per-function counts.

## Implementation and comparison

Every result equals an independent Python model, the README reading above. `src/node115-agent-erase-state/tests/sweep_115.rs`
replays all 508 #115 results through `sweep_agents` with the exchange clock as `Words`. It compares the primary
and named maps (order, names, valid_until), agent_to_user, the nonce rows and the pending list (order and sets). All agree.

Controls:

- 10 alternative readings are contradicted by the target:
  - expired already at equality (150 cases)
  - unsigned date (41)
  - absent owners kept (333)
  - empty named owner kept (297)
  - links scheduled only for missing owners (144)
  - links in agent_to_user order (135)
  - pending set replaced instead of extended (210)
  - deadline equal to the block time (440)
  - floor inclusive (231)
  - empty nonce row kept (320)
- 6 one-byte target mutants are each killed. The sites are the primary date compare `0x3d97b41`, the primary nanos branch
  `0x3d97b6a`, both owner-set tests (`0x3d97b34`, `0x3da7d8d`), the named nanos branch `0x3da7e2a` and the deadline
  nanosecond scale `0x3be8344`.
- `rust_mutants.sh`: 7 edits of `sweep_agents`/`prune_nonces` all fail `sweep_115`.

## Results and limitations

- With RE-001-i3914-l1-shared-pending-expiry-exec, both agent passes that run at block start (`0x3be8660`, `0x3be7fc0`)
  now execute on #115 bytes, and the Rust models agree. Erase `0x3be79a0` and the two approval writes are not executed yet.
- Inputs are well-formed maps with unique keys. Allocation failure and panics are not exercised. The owner set is built
  directly in the layout `0x2a8ccc0` produces. Running both functions in one chain is not done here.
- Next: execute erase `0x3be79a0` and the approval writes `0x3be8990`/`0x3be7200` the same way.
