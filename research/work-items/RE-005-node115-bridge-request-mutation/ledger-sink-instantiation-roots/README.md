# RE-005: which threads reach each instantiation of the finalized-withdrawal ledger event

- Component ID: bridge, withdrawals (#3917). This packet asks which runtime
  path reaches the recording instantiation `0x54f2840`, whose sink is slot
  `0x64ebc18` = `0x51fb310`. It also asks which paths reach the two
  discarding instantiations, `0x54f2b10` and `0x2c02dd0`. Their sink is slot
  `0x64e6ad0` = `0x3fbb2a0`.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: repository base `8afb1f76e` (see
  `offline.log`). There is no upstream source.
- Claim status: the following are observations: the edges, FDE owners,
  RELATIVE slots, vtable words, the lea sites and their spawn windows, the
  strings and length immediates, and the operand offsets. Calling the roots
  "threads" or a "tokio task" is inference from the spawn helper's strings
  and the vtable shapes. So is reading the 0xb70 layout shift as the size of
  the recording state.
- Scope included and excluded: included is the complete static caller
  closure of the three instantiations, the identity of their roots, and how
  each root is created. Excluded are runtime configuration, dynamic
  dispatch through data that RELATIVE relocations do not show, and
  `0x51fb310` itself. The vaults lane (c3) is decoding that sink. Its packet
  had not landed when this packet was written. Also excluded are the
  recorder `0x51ca4e0` and which branch of `0x2b41b70` spawns the task.

## Method

`verify.py` builds one reference census over all of `.text` and records
every statically resolvable edge into a function:
- E8/E9 rel32
- FF15/FF25 through a RELATIVE slot
- 48/4C 8B loads of a RELATIVE slot
- 48/4C 8D RIP-relative leas
- RELATIVE data relocations

Edge sites are mapped to FDE owners. From each instantiation it walks the
edges upwards until nothing new is found. A root is a function with no code
edge. Any member that data also references must have its slot read by code,
or be the root. Otherwise dynamic dispatch could enter the family there, and
the script fails. The recording family has one such slot, the GOT slot
`0x64e71d0` of `0x5a6e1e0`, and it has one code reader (`0x2a929ba`). The
census takes 14 s.

## Evidence (observations)

| Instantiation | Ancestors | Root | Root data slot |
|---|---|---|---|
| `0x54f2840` (recording) | 24 | `0x2a92960` | `0x64471b8` = vtable `0x64471a0` +0x18 |
| `0x54f2b10` (discard twin) | 30 | `0x5a34440` | `0x64b8a18` = vtable `0x64b8a00` +0x18 |
| `0x2c02dd0` (discard) | 20 | `0x2b1df60` | `0x6449fb0` = task vtable `0x6449fb0` +0 |

The three ancestor sets are pairwise disjoint. No function reaches two
instantiations, so the choice is fixed when the code is compiled, by the
path that runs. No runtime flag chooses between them. `records.json` lists
every edge.

Recording path. Vtable `0x64471a0` holds drop `0x2a93c50`, size 0x718,
align 8 and call_once `0x2a92960`. Two leas use it: `0x2aee351` in
`0x2aeaef0` and `0x2cb9881` in its twin `0x2cb6500`. Both are node
startup functions with Locations in `node/src/node.rs` and
`node/src/hl_node.rs`, and they reference the string "starting node".
At each site the code allocates and copies 0x718 bytes, sets RDI to "node
handle client blocks" (`0x605bc9`/`0x60f021`, ESI 0x19) and RCX to the
vtable, then calls slot `0x64e1750`. That slot is `0x15d63c0`, with
Locations `base/src/lu.rs:159`/`:162` and the strings "thread_spawn_forever"
and "failed to spawn thread".

`0x2a92960` calls slot `0x64e71d0` = `0x5a6e1e0`, which stores the label
"run_node_apply_abci_block" (0x19). Below it the chain is:
1. `0x4f122c0`
2. `0x4fcb590`
3. `0x56186c0`
4. `0x5a06600`, with `l1/src/abci/engine.rs` and "new abci digests
   reached quorum"
5. `0x5486720`
6. `0x5601e50`, with `l1/src/exchange/end_block.rs`
7. `0x54a2f90`
8. either `0x551c360` (call `0x551c978`), or `0x551cb40` followed by the
   switch `0x55faa80` (call `0x55fad3f`)
9. `0x54f2840`

Discard twin path. Vtable `0x64b8a00` holds drop `0x5a579d0`, size 0xb8,
align 8 and call_once `0x5a34440`. One lea uses it, at `0x5a6ce58` in
`0x5a6cbc0`. There the code allocates and copies 0xb8 bytes and names the
thread "node slow abci_state driver" (`0x93afe8`, ESI 0x1b). It spawns the
thread through the same slot `0x64e1750`. `0x5a34440` stores the labels
"spawn_slow_abci_driver_apply_block" (0x22) and
"spawn_slow_abci_driver_write_greeting" (0x25). Its chain runs through the
twin engine `0x5a04e40`, `0x5605ee0` and `0x54a3a00`, then `0x551f510` or
`0x55f99b0`, to `0x54f2b10`. Two rayon job bodies (`0x565dd80` and
`0x56696e0`, taken by lea in `0x4f0d6b0` and `0x59eae00`) also lead into
this family, and their ancestors return to the same root.

Discard path. `0x2b1df60` is the first word, `poll`, of a seven-function
tokio task vtable at `0x6449fb0`. Its one lea is at `0x2b3ac57` in
`0x2b3aba0`, whose only caller is `0x2b41b70` (call `0x2b4261c`). That
caller holds `node/src/startup.rs` Locations. It references the strings
"running non-validator to get initial abci state for consensus" (0x3d
bytes, up to the next string) and "initial_slow_state_for_join" (stored
with length 0x1b). The vtable has seven RELATIVE function words and then
raw 0x390, which fits tokio's task vtable. The chain runs from the task through
the engine `0x2d23610` and `0x2bda7c0`, then `0x2c08130` or `0x2c12690` and
the switch `0x2bdbaa0`, to `0x2c02dd0`.

Layout. The operands of the two bodies give these offsets:

| Field | Discard (`0x2c02dd0`) | Recording (`0x54f2840`) | Shift |
|---|---|---|---|
| Bridge2 state (RSI of the step) | `+0xba0` at `0x2c02e03` | `+0x1710` at `0x54f2873` | 0xb70 |
| history (R8 of the step) | `+0x3f08` at `0x2c02e0a` | `+0x4a78` at `0x54f287a` | 0xb70 |
| clearinghouse pointer / length | `+0x7c8`/`+0x7d0` | `+0x1338`/`+0x1340` | 0xb70 |
| sink receiver (RDI) | `+0xb9b` | `+0x7c0` | n/a |
| time | `+0x60` | `+0x60` | 0 |

The sibling packet `finalized-withdrawal-emulation` confirms these offsets
by execution: its state-step stub checks RSI and R8 for both layouts.

Byte controls. Each patches one edge in the census and must change the
derived record:
- Redirecting call `0x551c978` to `0x54f2b10` makes the recording and twin
  sets overlap.
- Redirecting call `0x2bdbd73` to `0x54f2840` makes the discard and
  recording sets overlap.
- Moving the FF15 at `0x2a929ba` to slot `0x64e71d8` makes `0x5a6e1e0` the
  root.
- Moving the vtable lea at `0x5a6ce58` loses the slow-thread creator.

## Inferences

- The recording instantiation runs only in the thread "node handle client
  blocks". That thread's closure, about 0x718 bytes, runs
  `run_node_apply_abci_block`.
- The "node slow abci_state driver" thread and a startup tokio task apply
  the same actions with a type whose sink discards the update. The task is
  probably the non-validator initial-state replay.
- The recording Exchange-like state has a 0xb70-byte member at `+0x7c0`, a
  region the discarding layout does not have. It ends just before the
  clearinghouse vector (capacity word at `+0x1330`). `0x51fb310` reads
  `[self+0x798]` (state `+0xf58`) and the byte at `self+0xb68` (state
  `+0x1328`). Both lie inside that member, so they are probably fields of
  the recorder state.
- Slot `0x64e0990`, which `0x51fb310` calls at `0x51fb3ae`, is `0x1629690`.
  `RE-001-node115-foundation-utc-time` (collector-clock) maps it as the
  chrono `Utc::now` clock entry. A recorded update therefore probably gets
  a wall-clock time beside the block time.

## Reproduce

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-sink-instantiation-roots/verify.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/ledger-sink-instantiation-roots && sha256sum -c MANIFEST.sha256)
~~~

Python 3 with the standard library and `tools/x86_115.py` (Image, FDE and
relocation views). The binary is never executed or interpreted here. Pass
`--write` to regenerate `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS, with 4/4 controls detected. See
  `offline.log`.
- Proof of change: adds this packet only. No Rust changes.
- Runtime logs: static analysis only. No captured execution, networking,
  keys or datasets.

## Implementation and comparison

Not applicable. This packet makes no implementation claim. It defines where
the Rust `LedgerSink` choice belongs: a recording sink for the client-block
thread, and `DiscardLedger` for the slow driver and the startup task.

## Results and limitations

The metrics:
- 3/3 instantiations have a single root
- 74 ancestors in total, with 0 shared
- 4/4 data-referenced members accounted for
- 3/3 creators tied to a vtable lea and spawn window
- 5/5 labels checked
- 4/4 controls detected

The census covers only the listed encodings. A function pointer built some
other way, such as computed or loaded from memory that RELATIVE relocations
do not cover, would not be seen. What the recorder stores, and when
`[self+0x798]` is None, is not established here.

No progress gate is requested. Next question: in `0x51ca4e0` (FDE
`0x51ca4e0..0x51ca7c4`), where do the time, 32-byte hash, delta and users
(0xc8 bytes) that `0x51fb310` copies end up? Interpreting `0x51ca4e0` on the
emulation packet's withdraw delta would answer it. Coordinate with the vaults
lane on `0x51fb310`.
