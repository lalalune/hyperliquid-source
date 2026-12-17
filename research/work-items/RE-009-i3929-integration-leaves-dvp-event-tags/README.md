# RE-009 #3929: dvp checkpoint event names to the folded root leaf

Storage / ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2ebe0cd1`; precommit fetch inspected through `8d1ee70a2` with no
overlapping leaf join or relevant helper/engine changes. Static observations
and independently authored MIT Rust.
No captured program execution, format changes or gate claims.

## New identity

The unresolved event child in `dvp-fold-order` is a **one-child subtree**.
Its leaf at **[8,2,0,1,2,0]** receives one **eight-byte little-endian ordinal**
per deque record, in logical deque order. It is neither a stream of native
one-byte discriminants nor a stream of MessagePack names. The named checkpoint
writer and root visitor read the same payload byte (+0x38), at +0x48 in each
80-byte `(Time, EthEventId)` record:

| Checkpoint spelling | Native byte | Eight-byte leaf contribution |
| --- | ---: | --- |
| Deposit | 0 | `0000000000000000` |
| InvalidatedWithdrawal | 1 | `0100000000000000` |
| RequestedWithdrawal | 2 | `0200000000000000` |
| FinalizedWithdrawal | 3 | `0300000000000000` |
| FinalizedValidatorSetUpdate | 4 | `0400000000000000` |
| RequestedValidatorSetUpdateEvent | 5 | `0500000000000000` |

These spellings/order come from the actual writer table, not inferred type
names. In particular tag 4 is finalized and tag 5 includes the `Event` suffix.
`project.rs` compares two independently represented inputs: extracted checkpoint
names and synthetic materialized ring records. It supplies only this leaf's
bytes. An empty deque returns `None` (unvisited), not an invented empty hash.
Duplicates are retained; wrapped suffix precedes prefix. The element count
belongs to [8,2,1], not this stream. The named input API is not an RMP decoder.

## Native joins and boundaries

All coordinates are original ELF VAs. `native.json` pins bytes, actual indexed
FDE bounds, two six-entry signed-offset tables, literal operands, seven
relocations and five direct calls. `observations.txt` retains compact original
byte-bearing Capstone output. No normalization masks or code transplantation.

- Bridge2 named `dvp` at `0x5afbb54..0x5afbb81` and root descriptor setup at
  `0x44e70ce..0x44e70e3` both select +0x60. The root sequence visitor
  `0x450e330` and its tuple/payload descriptors reach `0x3d3bc50` and
  `0x44e7f20`. The latter selects +0x38 as child 2, descriptor `0x648cec8`.
  Its +0x18 relocation reaches `0x44e7a70`; +0x20 reaches `0x43d1400`.
- Complete constructor `0x43d1400..0x43d1449` allocates one 24-byte child,
  initializes its sentinel to `0x8000000000000001`, and stores count 1.
  Complete visitor `0x44e7a70..0x44e7cbc` (588 bytes, including unwind tail)
  indexes `0x7d018c` with the source byte. Six arms stage qwords 0 through 5.
  Signed overflow of `0 - destination[0]` returns status 1; zero child count
  returns 2. Any positive child count selects the first child, without advancing
  that pointer. There is no native bounds check for invalid event bytes.
- On a fresh sentinel child, slot `0x64df560` reaches leaf constructor
  `0x14196d0`; the visitor calls drop helper `0x41c70d0` then installs the
  returned three words. Constructor stores at `0x14197ef..0x1419802` establish
  capacity 0x8000 and length zero; `0x141989b..0x14198af` establishes leaf tag
  `0x8000000000000000`. Both fresh/existing arms call slot `0x64df538`,
  relocation target `0x14199b0`, with the staged qword and the SAME child.
  Its inline path appends eight bytes and returns status 4; remaining capacity
  exactly eight takes the fallback, as does smaller capacity. Allocator,
  fallback failure, unwind and final hash closure are not reconstructed here.
- Checkpoint sequence calls at `0x5282120/0x528217e` reach `0x5305ca0`.
  The owned-buffer arm adds +0x10 at `0x5305f7b` and calls `0x5afc290`.
  `0x5afc378` loads payload +0x38; named mode emits key byte `e` at
  `0x5afc3af`. Both named/unnamed dispatches index `0x93d2c0` and select
  the six exact names above. Each length operand is checked, including the
  shared length-19 arm and the length-32 tag-5 arm.

Scope was selected after successful fetch and review of main, worker48's
prior branches/commits `0b730cd2c`, `39a9736b0`, `fab571960`, the bridge-scalars
and dvp-fold packets, alt-bridge-records, event-id-buffer, root-enum-five-way,
root-groups and the empty catalogue seed list. Generic visitor `0x44e7a70`
already has a registered layout-model comparison; this packet claims **no new
function coverage**. Its new proof is the specific checkpoint-name/native-byte/
root-path join and ordered preimage comparison, previously left open by the
integration packet. Earlier decoder type-name guesses are not imported.

## Replay and results

From repository root, no arguments, offline:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-dvp-event-tags/replay.py
git diff --check
```

Paths derive from the script location; no `/home/user/jobs/8` dependency.
The same no-argument replay also passed from `work/next-nine-48`.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
`59807616e`, GNU objdump 2.42 for exploratory disassembly. Existing Python
reader dependencies are SHA-256 pinned in `dependencies.json`. `MANIFEST.sha256`
pins the authored packet and raw outputs. `--capture` is observation capture;
normal replay compares retained bytes and disassembly without rewriting them.
Only ignored `work/next-nine-48/event-tags` receives build/test artifacts.

`offline-log.txt`: 14 FDE-contained windows; 6 event-name joins; 597 frozen
snapshot corruption controls; 3,273 cross-representation cases each at Rust
opt-level 0 and 2 (edition 2024, serial builds); 5 compiled mutants rejected.
Cases cover every event sequence through length four, capacities 0..12 with
all valid heads/counts, poison 0/255 outside the event byte, all invalid byte
values 6..255, invalid headers, unused invalid storage, and repeated events.
Mutants reverse ordinals, reverse endianness, select the neighboring byte,
use physical order, or turn unvisited into empty. The physical-order mutant
produces an expected unused-variable warning retained in the original log.
These are synthetic cross-representation checks, not captured target outputs.
Snapshot corruption controls test integrity, not semantic correctness.

`make -j2 doctor verify` and `make -j2 reproduce` passed; full logs remain under
`work/next-nine-48`. Doctor reports exact rebuilding is not ready. Full suite
and catalogue are assigned to the coordinator. The second initial fetch hit
an existing shallow lock; it was left untouched and the first fetch succeeded.

## Assumptions and remaining gaps

Assumes valid immutable materialized storage, a successfully constructed tree,
successful prior Time visits and successful append/finalization. This Rust
projection rejects corrupt inputs for its own safety; no corresponding native
validation is claimed. It neither reproduces native allocation/error ABI nor
executes the target. Complete dvp timestamp normalization, checkpoint decoding
into the actual in-memory enum, finalization of unvisited children and genuine
same-height checkpoint/root comparisons remain outside this result.
`engine.rs` still lacks materialized target Bridge2 state, so replacing its
sample leaf would not establish parity. No local root or acceptance changed.
Next: join the actual decoder's event-name arms to these memory discriminants,
then compare a complete dvp subtree after timestamp and empty-child closure.
