# RE-009 #3929: complete dvp event-kind checkpoint/root join

Component storage / abci. Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `fab571960` (earlier worker48 commits preserved). Initial main
inspection after fetch: `42a0081a4`. Claim: static observations plus conditional
semantic projection, not execution or binary identity. Files owned: this packet
only; no engine, local formats, registries or gates changed.

## Finding

The remaining event-kind field in Bridge2 `dvp` is **a one-child branch**,
not a byte leaf. For each 80-byte deque record, the byte at record +0x48
(payload +0x38, named checkpoint key `e`) selects one of six cases:

| Native tag | Checkpoint event name | Root child preimage per visit |
| --- | --- | --- |
| 0 | Deposit | LE64(0) |
| 1 | InvalidatedWithdrawal | LE64(1) |
| 2 | RequestedWithdrawal | LE64(2) |
| 3 | FinalizedWithdrawal | LE64(3) |
| 4 | FinalizedValidatorSetUpdate | LE64(4) |
| 5 | RequestedValidatorSetUpdateEvent | LE64(5) |

The complete new stream is at `[8,2,0,1,2,0]`: concatenate the eight-byte
encodings in logical deque order, using the same child for every record.
The stream excludes event names, length prefixes, padding and per-element
child indexes. No records means this path is absent, not an empty leaf; the
outer count leaf still receives LE64(0), as established by the preceding packet.

The constructor creates exactly one absent child. The visitor itself accepts
any non-leaf parent with at least one child, touches only child 0, returns 1
for a leaf parent, 2 for a zero-child branch, and forwards the qword writer's
status. An existing branch at child 0 receives status 0 from that writer.
Successful repeated visits append to an existing leaf; no reset occurs on an
event-kind change. Tags outside 0..5 are excluded from this projection: native
code dispatches without an observed range check, so harness rejection is not a
target admission claim.

## Evidence

All addresses are original ELF VAs. `native.json` records actual indexed FDE
bounds, exact selected bytes, four relocations, both six-entry jump tables,
all 14 call edges and direct branch edges of the enum visitor.
`observations.txt` retains only 923 bytes of focused disassembly.

- Prior packet [dvp-fold-order](../RE-009-i3929-integration-leaves-dvp-fold-order/README.md)
  binds Bridge2 +0x60 to root slot [8,2], deque order to checkpoint iteration,
  and record +0x10 to its payload subtree. This replay reruns that packet's
  ELF join checks, not merely its narrative.
- Payload visitor `0x44e7f20..0x44e8004` places payload +0x38 at child 2 via
  descriptor `0x648cec8`. Relocations +0x18 / +0x20 reach enum visitor
  `0x44e7a70..0x44e7cbc` and constructor `0x43d1400..0x43d1449`.
- The constructor allocates 24 bytes and publishes capacity/count 1, with
  child marker `0x8000000000000001`. Allocation failure calls its existing
  handler; no allocator reconstruction is claimed.
- The entire enum visitor is decoded. Its six signed relative entries at
  `0x7d018c` reach blocks that store qwords 0..5 on the stack. Every block
  applies the parent guards and reuses `[parent+8]`, constructing that child
  only when absent. All converge at `0x44e7c7f`, which supplies the stack
  qword to the writer through `0x64df538 -> 0x14199b0`. Initialization uses
  `0x64df560 -> 0x14196d0`. The full body includes cleanup publication and
  unwind-resume edges; their called implementations are not reconstructed here.
- The record checkpoint writer advances its pointer by 0x10 at `0x5305e2d`
  and calls payload serializer `0x5afc6b0..0x5afc925` at `0x5305e3c`.
  The serializer reads the same payload byte at `0x5afc7a1`, uses key `e`
  at `0x93e632`, dispatches through `0x93d2d8`, and sends the six exact strings
  to `0x57cf860`. Replay resolves each string through its actual CFG path;
  name mapping is not inferred from numerical order alone.
- The qword writer's selected inline path appends eight unchanged little-endian
  bytes and returns 4. Remaining capacity must be strictly greater than eight;
  exact fit enters the existing fallback. Buffering, hash finalization and
  allocation/error helpers remain dependencies, not new identity claims.

## Overlap and provenance

The existing bridge-event identifier and serializer packets already establish
these six names, but do not join this `dvp` field to its folded root stream.
The earlier worker48 packet explicitly left enum child `[8,2,0,1,2]` open.
Initial current-main searches for `0x44e7a70`, `0x44e7f20`, `0x648cec8` and
`dvp-fold-order` found no overlapping semantic packet. The catalogue contains
no inferred reference-address seeds. Bounds here come from actual indexed
FDEs, not literal hits. See `validation.txt` for the final main refresh result.
`source-hashes.json` pins reused static tooling and the preceding evidence.

## Reproduce

From repository root, offline, with the pinned artifact and Rust toolchain:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-dvp-event-kind/replay.py
(cd research/work-items/RE-009-i3929-integration-leaves-dvp-event-kind && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0. `replay.py`
compares freshly extracted evidence with the committed record, checks original
FDE boundaries and CFG targets, then compiles `project.rs` sequentially with
`rustc --edition=2024 -C opt-level=2` as tests and as a driver. Only independently
authored Rust executes. Build products go under ignored `work/worker48-dvp-event-kind`;
no tracked files change. `--capture` is an explicit maintainer-only regeneration
mode and is not used during replay. No operand normalization or target byte
transplantation. Native ABI/byte comparison and two-build identity are not measured.

Actual results in `offline-log.txt`: 7 new FDE-contained windows, all six
name/tag joins, 30 evidence corruption controls; prior 12-window join check
with 36 byte and six relocation controls; two Rust tests; 1,885 Rust/Python
sequence comparisons (all 1,555 combinations through length four and 330
wrapped deque cases). Controls distinguish sorting, byte versus qword width,
big endian, event names, absent versus empty, wrong child kinds, extra children,
case-sensitive names and FDE/table/relocation damage. Unknown-name rejection is
only the projector's input contract. Synthetic results are not captured roots.
The non-test Rust build emits two dead-code warnings for guard-only variants;
both are exercised by the Rust tests. No check failure was bypassed.

`make doctor verify` and `make reproduce` passed. Verbose logs remain under
`work/worker48-*`; baseline/final full suite and catalogue belong to coordinator.

## Assumptions and remaining gaps

Assumes valid materialized deque records, compatible preceding child visits,
successful allocation/appending, and no intervening mutation. The independently
authored Rust models normal enum visitor semantics, not the native allocator,
unwind ABI, arbitrary corrupt memory, complete checkpoint parsing or admission.

This closes the six-way enum data dependency and named field join. Timestamp
conversion has separate evidence but remains uncomposed with this deque's full
subtree. Complete dvp subtree reduction, `dvs`, actual H/H+1 checkpoint values,
and replay/root parity remain open. The engine cannot substitute this partial
subtree for its sample bridge leaf without the missing state and a format change.
No full identity or acceptance credit. Next: compose the existing canonical
Time writer with all dvp streams and the absent-child reduction contract.
