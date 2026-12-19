# RE-001 #3914: primary-agent approval write 0x3be8990 executed end to end on #115 bytes, checked against `approve_primary`

- Component ID: l1-shared (issue #3914: "Agent behavior vectors", primary approval `0x3be8990`). The Rust model is
  `approve_primary` in `src/node115-agent-erase-state/tracker.rs`. It is the former body of `write_primary`, split
  out so the model's unit matches the binary function: `write_primary` keeps the caller's pending-owner check
  (status `0x173`) and then calls `approve_primary`. No rule changed.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `697fc96b55`.
- Claim status: observation for the executed results (status word, state after the write, table and tree
  invariants, live allocations). The map roles are inference carried over from RE-010-node115-agent-approve-partial
  and RE-001-i3914-l1-shared-agent-sweep-exec. No gate change, no window registered. This is behaviour evidence
  only; the byte identity of `0x3be8990` stays open (226 of 230 instructions, per the partial packet).
- Scope included: `0x3be8990` (FDE `0x3be8990..0x3be8dc1`, 1,073 B) and every function it reaches by direct call or
  through a RELATIVE GOT slot (33 FDEs, slot list in records.json), executed together. These include the
  agent_to_user lookup `0x4716b00`, the primary lookup `0x4716d90`, the primary swap-remove `0x4715c00`, the primary
  insert `0x3eca380` and agent_to_user insert `0x3eccdb0` with table and entry growth, the chrono functions behind
  the six-second deadline, the BTreeSet insert `0x3900d60`, the pending insert `0x3eca790` and the drop of the
  replaced set `0x392ffe0`. Excluded: the caller (the primary path after the pending-owner check at `0x2c75ac7`),
  the landing pad and `_Unwind_Resume`, and the allocator and libc (hooked).

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
P=research/work-items/RE-001-i3914-l1-shared-agent-approve-exec
python3 -B $P/verify.py > work/approve.log; cmp work/approve.log $P/offline.log   # about 3 s
(cd src/node115-agent-erase-state && cargo +1.95.0 test --offline --locked --features tracker --test approve_115)
bash $P/rust_mutants.sh                                                           # caught 7 of 7
(cd $P && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates records.json and `src/node115-agent-erase-state/tests/approve_vectors.tsv`. Without it, both
are checked for drift.

## Evidence

Arguments, read from the prologue `0x3be89a1..0x3be89aa` and the first loads: RDI = 2-byte status out, RSI =
tracker, RDX = owner (20 B), RCX = time (12 B), R8 = the approved `MainAgent` (valid_until 12 B, agent at +0xc).
The write uses three tracker maps, with the layouts of the sweep packet: primary at `+0x0` (entry 0x40 B,
valid_until, agent +0xc, hash +0x20, owner +0x28; hasher `+0x38/+0x40`), agent_to_user at `+0x90` (entry 0x30 B,
hash, agent +8, user +0x1c; hasher `+0xc8/+0xd0`) and pending at `+0x120`. Every other tracker byte was filled with
`0x5A` and is unchanged after each run.

Observed flow (status `0x1a2` unless stated):

1. Zero agent (`0x3be89bf..0x3be89e0`): `0x4715c00` removes the owner's primary row by swap-remove (the last row
   takes its place). If there was one, its agent is scheduled. agent_to_user is not touched.
2. Agent already in agent_to_user (`0x4716b00`): status `0x54` unless the bound user is the owner and the owner's
   current primary agent is the same agent (`0x3be8a0d..0x3be8a7e`). Then `0x3eca380` overwrites the row in place
   (new valid_until), nothing is scheduled.
3. Agent not bound: `0x3eccdb0` appends `(agent, owner)` to agent_to_user, then `0x3eca380` writes the primary row
   (in place if the owner had one, else appended). A displaced agent is scheduled; its agent_to_user row stays.
4. Scheduling (`0x3be8b8c..0x3be8d83`): agent paired with the time plus 6.0 s (`0x458e08`; leap second consumed,
   date carry, maximum `0x4679d0` on overflow), inserted into a fresh set that replaces the owner's pending set
   (`0x3eca790`, an absent owner appended); the old set is dropped (`0x392ffe0`).

The function does not check valid_until; it stores the argument's value as given.

Vectors: 632 cases (32 written by hand, 600 seeded, `random.Random(39140008)`). They cover:

- 75 clears with a primary, 55 without; 78 re-approvals of the current agent
- 115 first primaries, 165 replacements; 144 refusals with `0x54` (114 agents bound to another user, 30 bound to
  the owner but not its primary)
- 127 pending sets replaced, 113 pending owners appended, 111 old-set nodes freed
- 148 primary, 95 agent_to_user and 106 pending table growths
- deadlines: 77 cross midnight, 77 start in a leap second, 10 take the maximum fallback

After each run verify.py checks the table invariants of the three maps, the tree parent links, that the inputs are
untouched, and that the live allocations are exactly the reachable ones (no leak, no early free).

Executed 2,900 of 4,879 instructions over 33 functions; `0x3be8990` itself 224 of 230 (the rest is the landing pad).
Six reached functions never ran: the panic helper `0x1681dc0`, the in-place rehash helper `0x3ddcee0`, three entries
`grow_one` bodies (`0x43bbb80`, `0x43bbe90`, `0x43bc3d0`) and the float rounding helper `0x63efe40`.

## Implementation and comparison

Every result equals an independent Python model, the reading above.
`src/node115-agent-erase-state/tests/approve_115.rs` replays all 632 #115 results through `approve_primary` and
compares the status, the primary map (order, agent, valid_until), agent_to_user (order), the pending list (order and
sets), and that the named and nonce maps stay empty. All agree.

Controls:

- 10 alternative readings are contradicted by the target: clear keeps order (20 cases), clear schedules nothing
  (75), re-approval refused (78), foreign agent accepted when it is the owner's primary (4), replacement schedules
  nothing (165), binding not added (280), displaced binding removed (140), replaced row moves to the end (79),
  pending set extended (97), deadline equal to the time (238).
- 7 one-byte target mutants are each killed: zero test `0x3be89e1`, binding hit `0x3be8a08`, bound-user compare
  `0x3be8a3c`, primary-present `0x3be8a50`, current-agent compare `0x3be8a7f`, displaced-primary test `0x3be8b87`,
  deadline nanosecond scale `0x3be8bc6`.
- `rust_mutants.sh`: 7 edits of `approve_primary` all fail `approve_115`.

## Results and limitations

- With the erase, expiry and sweep packets (RE-001-i3914-l1-shared-agent-erase-exec,
  RE-001-i3914-l1-shared-pending-expiry-exec, RE-001-i3914-l1-shared-agent-sweep-exec), four agent tracker writers
  now run on #115 bytes and the Rust models agree. The named approval `0x3be7200` is not executed yet.
- Inputs are well-formed maps with unique keys. Allocation failure and panics are not exercised. The caller's
  pending-owner check and deadline validation are not executed here.
- Next: execute the named approval `0x3be7200` (with its owner limit and the three unlimited owners) the same way.
