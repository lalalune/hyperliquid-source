# RE-001 #3914: named-agent approval write 0x3be7200 executed end to end on #115 bytes, checked against `approve_named`

- Component ID: l1-shared (issue #3914: "Agent behavior vectors", named approval `0x3be7200`). The Rust model is
  `approve_named` in `src/node115-agent-erase-state/tracker.rs`. It is the tail of `write_approved`, split out so the
  model's unit matches the binary function: `write_approved` keeps the caller's zero-key and pending-owner checks and
  passes `Allowance::bonus()` as the R9 value. The row limit is now computed from that value with saturating
  arithmetic (`2 * bonus + 3`, `u64::MAX` on overflow), which is what the target does; for the bonus values
  `Allowance` produces (at most 80) it equals the old `3 + 2 * bonus`. `Allowance::limit` is removed.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `697fc96b55`.
- Claim status: observation for the executed results (status word, limit word, state after the write, table and
  tree invariants, live allocations). The map roles are inference carried over from
  RE-010-node115-agent-named-approve-partial and RE-001-i3914-l1-shared-agent-sweep-exec. No gate change, no window
  registered. This is behaviour evidence only; the byte identity of `0x3be7200` stays open (frame residue, see
  RE-010-node115-agent-named-approve-partial).
- Scope included: `0x3be7200` (FDE `0x3be7200..0x3be7996`, 1,942 B) and every function it reaches by direct call or
  through a RELATIVE GOT slot (30 FDEs, slot list in records.json), executed together. These include the
  agent_to_user lookup `0x4716b00` and insert `0x3eccdb0`, the named-map lookup `0x3ee6c20` and insert `0x3ec6620`
  with table and entry growth, the `Vec<ExtraAgent>` growth `0x43bbe90` (slot `0x64e60b0`), the chrono functions
  behind the six-second deadline, the BTreeSet insert `0x3900d60`, the pending insert `0x3eca790` and the drop of the
  replaced set `0x392ffe0`. Hooked: the allocator and libc, the panic slots, and the call through slot `0x64df9f0`
  (RELATIVE to `0x5c87d50`) that runs the Once at `0x64f01d8`. Excluded: the caller (after the zero-key and
  pending-owner checks), the landing pads and `_Unwind_Resume`.

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
P=research/work-items/RE-001-i3914-l1-shared-agent-named-approve-exec
python3 -B $P/verify.py > work/named.log; cmp work/named.log $P/offline.log   # about 3 s
(cd src/node115-agent-erase-state && cargo +1.95.0 test --offline --locked --features tracker --test named_115)
bash $P/rust_mutants.sh                                                       # caught 9 of 9
(cd $P && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates records.json and `src/node115-agent-erase-state/tests/named_vectors.tsv`. Without it, both are
checked for drift.

## Evidence

Arguments, read from the prologue and first loads: RDI = result (status `u16` at +0, `u64` at +8), RSI = tracker,
RDX = owner (20 B), RCX = time (12 B), R8 = the approved `ExtraAgent` passed by value (name `String` cap/ptr/len,
valid_until at +0x18, agent at +0x24), R9 = bonus. The write uses the named map at `+0x48`, agent_to_user at `+0x90`
and pending at `+0x120`, with the layouts of the sweep packet. Every other tracker byte was filled with `0x5A` and is
unchanged after each run; the result's padding bytes are unchanged and +8 is written only with `0x5a`.

Observed flow (status `0x1a2` unless stated):

1. Name length (`0x3be7214..0x3be7220`): only 1 to 16 bytes pass; otherwise status `0x56` and the argument's name is
   freed. This is checked before the agent.
2. Agent already in agent_to_user (`0x4716b00`): status `0x59`, name freed.
3. The owner's named entry is found or appended with an empty `Vec` (`0x3ee6c20`, `0x3ec6620`).
4. A row with the same name (length, then `bcmp`) is overwritten with the argument (new name buffer, valid_until and
   agent; the old name is freed) and its old agent is scheduled: time + 6.0 s (`0x458e08`; leap second consumed;
   maximum `0x4679d0`), the owner's pending set replaced by that singleton (absent owner appended), the old set
   freed.
5. Otherwise the limit is `2 * R9 + 3`, saturating at `u64::MAX` (`0x3be75ee..0x3be761a`). Owners equal to one of
   the three 20-byte constants at `0x7c936d`, `0x7c9381`, `0x7c9395` skip it. Others with at least that many rows get
   status `0x5a` with the limit at +8, and the name is freed. Before that the target reads the Once state at
   `0x64f01d8` (initial value 3 in `.data`) and calls `0x64df9f0` when it is not 0; the result is the same either
   way (9 runs with state 3). Otherwise the row is appended, growing the `Vec` when full.
6. After 4 or 5, `(agent, owner)` is appended to agent_to_user (`0x3eccdb0`). A displaced agent keeps its row.

The function does not check valid_until or a zero agent; the caller handles both.

Vectors: 652 cases (52 written by hand, 600 seeded, `random.Random(39140009)`). They cover:

- 418 accepted (143 replacements, 275 appends, 113 new owner entries, 9 appends that reach the limit), 137 `0x56`
  name-length refusals (lengths 0 and 17 to 40), 56 `0x59` bound agents, 41 `0x5a` limit refusals
- 13 unlimited owners above the limit, 160 cases with bonus at least 2^62 (saturation)
- 75 pending sets replaced, 68 pending owners appended, 79 old-set nodes freed
- 85 named, 80 agent_to_user and 63 pending table growths
- deadlines: 40 cross midnight, 39 start in a leap second, 6 take the maximum fallback

After each run verify.py checks the table invariants of the three maps, the tree parent links, that the inputs are
untouched, that the argument's name buffer is live exactly when the write is accepted, and that the live
allocations are exactly the reachable ones (no leak, no early free).

Executed 2,728 of 4,718 instructions over 30 functions; `0x3be7200` itself 367 of 398 (the rest are the bounds
panic, landing pads and unwind paths). Six reached functions never ran: the panic helper `0x1681dc0`, the in-place
rehash helpers `0x3ddc8b0`, `0x3ddcee0`, `0x3ddd970`, the entries `grow_one` `0x43bc3d0` and the float rounding
helper `0x63efe40`.

## Implementation and comparison

Every result equals an independent Python model, the reading above.
`src/node115-agent-erase-state/tests/named_115.rs` replays all 652 #115 results through `approve_named` and compares
the status and limit, the named map (order, names, valid_until), agent_to_user (order), the pending list (order and
sets), and that the primary and nonce maps stay empty. All agree.

Controls:

- 11 alternative readings are contradicted by the target: names of 0 to 16 bytes (39 cases), names of 1 to 17
  bytes (34), bound agent checked first (12), same name appended instead of replaced (143), replacement schedules
  nothing (143), binding not added (418), limit inclusive (21), limit `bonus + 3` (21), unlimited owners limited
  (13), pending set extended (61), deadline equal to the time (142).
- 7 one-byte target mutants are each killed: name-length branch `0x3be7220`, binding hit `0x3be7266`, bcmp result
  `0x3be741a`, limit branch `0x3be76b4`, first unlimited owner `0x3be764c`, the `+3` of the limit `0x3be7612`,
  deadline nanosecond scale `0x3be74f8`.
- `rust_mutants.sh`: 9 edits of `approve_named` all fail `named_115`.

## Results and limitations

- With the erase, primary approval, expiry and sweep packets, all five agent tracker writers named in #3914
  (`0x3be79a0`, `0x3be8990`, `0x3be7200`, `0x3be8660`, `0x3be7fc0`) now run on #115 bytes and the Rust models agree.
- Inputs are well-formed maps with unique keys, distinct names per owner, and ASCII names. Allocation failure and
  panics are not exercised. The Once body behind `0x64df9f0` is not executed. The callers (`0x2c75620` and the
  checks before it) are not executed here.
