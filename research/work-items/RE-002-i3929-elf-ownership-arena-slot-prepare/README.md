# RE-002 #3929: executable proof for arena slot preparation

Component: elf / RR04 data and executable integration. Sole target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `359d72153` (prior arena-index ABI packet retained unchanged).
New files are confined to this packet; no gate or registry change.

## Question and prior work

What updates the count and slot array consumed by the previously recovered
RR04 arena-index callbacks, and what persists when slot preparation fails?
The 69 residual-pointer ownership classifications are already established
by the [control-tree packet](../RE-002-i3929-elf-ownership-jemalloc-ctl/).
The [callback packet](../RE-002-i3929-elf-ownership-arena-index-abi/) left
state writers open. The existing RE-018 second-handler-caller-1site-63a5550-count
packet describes this helper in prose, explicitly without a verifier or tests.
That description is credited, not presented as a new discovery.

The missing proof addressed here is an independently authored Rust state
transition compared with static evaluation of the **entire 341-byte helper**,
including list removal, slot publication, partial failures and counter update.
Neither implementation nor expectations are copied from unlicensed source.
New code and documentation are MIT. No external source or target execution.

## Binary evidence

All coordinates are original ELF VAs. `observations.json` preserves bytes,
file offsets, SHA-256, exact FDE record offset, all 97 decoded instructions,
14 branch edges, all three calls, and both incoming caller slices.
FDE `[0x63a5550,0x63a56a5)` has three returns, no external jumps, and eleven
INT3 bytes after its end. FDE extent plus complete decoding/CFG/return/padding
supports this selected function boundary; no whole-node denominator is inferred.

Two actual RELATIVE relocation chains from root `0x64da4c0` reach the callers:

| Named control | Node | Handler relocation slot | Handler FDE | Call to helper |
| --- | --- | --- | --- | --- |
| arenas.create | 0x64dde78 | 0x64dde98 | [0x63a5950,0x63a5bef) | 0x63a59fc |
| experimental.arenas_create_ext | 0x64da798 | 0x64da7b8 | [0x63a56b0,0x63a594f) | 0x63a5757 |

Replay traverses the named-child arrays from the root rather than guessing
ownership from proximity. It preserves every parent +24 RELA record on these
paths, each leaf's 40-byte storage, its name and +32 handler relocations.
Pointers are load-base plus RELATIVE addend; raw zero-filled pointer storage
is not used as the relocated target. Both caller slices pass context in RDI
and a stack parameter object in RSI, then test EAX against `0xffffffff`.
The seed catalogue has no inferred address seeds; the authenticated FDE parser
supplies the ranges. Existing allocator caller/dispatch packets overlap the
address descriptions but contain no equivalent executable state comparison.

Observed helper contract, assuming valid referenced memory and declared
opaque-call responses:

* Load state through global `0x6712130`. State +8 is a u32 count; +16 is a
  list anchor; +24 starts the qword slot array.
* If the anchor or its +16 link is null, select the count. Otherwise select
  anchor.next, detach it from the circular doubly-linked list (+8 previous,
  +16 next), and use its first u32 as the index. A singleton clears the
  anchor. A selected non-singleton becomes self-linked. These writes occur
  **before** allocation or construction can fail.
* Map index 4096 to slot 0, 4097 to slot 1, otherwise use wrapping-u32
  `index + 2`. If the slot is null, call `0x636b0a0`, then `0x636b370`
  with `(context, prior return, 0x93e0, 16)` in RDI/RSI/RDX/RCX.
* A null allocation returns `0xffffffff`. On success, store the index at
  allocation +0, allocation+88 at +80, then publish the pointer in the slot
  at `0x63a565f`. No flag-byte store occurs in this helper.
* Call `0x634ebb0(context, index, incoming RSI)`. Null returns `0xffffffff`
  **without undoing** list removal or published slot. Non-null reloads the
  global state pointer and increments its u32 count only when it equals the
  selected index; return the selected index. Increment wraps at u32 width.

The fixture also exercises `head.next == head` with `head.previous != head`:
this takes `0x63a569c`, stores the previous pointer as anchor, then joins the
unlink block. It is an intentionally inconsistent graph boundary control,
not evidence of a reachable allocator state. Likewise special/maximal indices
with synthetic successful constructors test machine widths, not runtime
acceptance by the actual downstream allocator.

## Reproduce and comparison

From the repository root, offline:

```sh
python3 research/work-items/RE-002-i3929-elf-ownership-arena-slot-prepare/replay.py
(cd research/work-items/RE-002-i3929-elf-ownership-arena-slot-prepare && sha256sum -c MANIFEST.sha256)
make -j2 doctor verify
make -j2 reproduce
```

No-argument replay authenticates the complete target, recomputes relocations,
FDEs and instruction records, and checks frozen observations and case output.
It writes only temporary files beneath ignored `work/worker46-slot/`; it does
not modify tracked files. `--record` is an authoring option, not verification.
Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42 and rustc 1.95.0 are recorded
with the two repository parser hashes in observations.json.

The evaluator is a fail-closed interpreter of the decoded instruction subset
on synthetic integer addresses and byte maps. It never loads target code as
executable memory. All three external calls are opaque: caller-saved registers
are invalidated; declared return values are supplied; memory is unchanged by
the call oracle. Call arguments, callee-saved registers, stack balance and
mapped reads/writes are checked. This explicit abstraction is **not recovery
of the three callees or their transitive effects**.

`model.rs` uses an independently expressed list/slot state transition with
wrapping u32 arithmetic. It has only standard-library dependencies; no Cargo
graph is invented. Replay compiles twice with `rustc --edition=2021 -C
opt-level=2`, runs only these newly authored binaries, and compares returned
index, ordered call targets and **every modeled non-stack memory byte** against
the static evaluator. Two compiler outputs agree in behavior; original binary
hashes are retained in offline.log. No source-vs-target machine-code equality,
normalization masks or integrated implementation claim is made.

All **1,518 cases** agree. They cover empty/null-next state, rings of one to
four nodes, the inconsistent-graph control, present/missing slots, allocation
and constructor failure, count equality/recycling, both special indices and
u32 overflow boundaries. Every non-padding instruction (94/97) and both edges
of every conditional branch are visited; the three unvisited instructions
are internal NOP padding. This finite corpus is not an exhaustive state proof.

`cases.tsv` columns: count, selected index, ring shape (0 empty, -1 null next,
-2 inconsistent graph, positive = ring length), slot-present, allocation-fails,
constructor-fails, returned u32, final count, final anchor, final slot pointer.
`sample_transitions` preserves raw call arguments and detached-node links for
six representative cases. Frozen expected data is checked after recomputation.

Six in-memory instruction mutations are detected: wrong count increment,
inverted count equality, inverted constructor failure, wrong slot offset,
wrong inline pointer displacement and omitted unlink store. Controls report
semantic mismatches separately from unmapped-memory rejections. Three deleted
memory-byte controls fail closed. Captured artifact bytes remain unchanged.

## Validation, assumptions and remaining gaps

`make doctor verify` passed (default single make job); `make -j2 reproduce`
passed. Verbose output is under ignored `work/worker46/`. Frozen replay passed;
`offline.log` preserves its original result. Initial development rejected a
self-XOR read of an uninitialized abstract register; explicitly recognizing
self-XOR's defined zero result fixed the evaluator, and all checks were rerun.
Full suite/catalogue and shared registration remain coordinator-owned.

The synthetic allocation provides the 96-byte prefix accessed by this helper;
the actual requested allocation is 0x93e0 bytes. Initial byte contents and
external-call memory stability are fixture assumptions, not allocator-zeroing
proofs. Actual allocation/constructor side effects, locking, failure retries,
valid runtime count bounds, all state writers, and callback flag activation
remain unresolved. No claim covers arbitrary corrupt graphs or every possible
input. The table builder at 0x63a8240 was inspected as a lead, not reconstructed
or added to comparison coverage here. No whole-ELF identity or gate credit.

Next: establish the allocation and construction helpers' memory contracts,
particularly the +4 active flag and whether a failed constructor can change
state despite this helper retaining its slot. This is required to replace the
explicit call oracle with a compositional implementation.

Pre-commit upstream overlap check: `git fetch origin main` completed, followed
by a successful bounded refresh to
`7b56eb22394aebca03c9651c4c6216119fa96d0e`. `git grep` on that tree found
only the credited RE-018 helper prose and its two adjacent caller packets for
`63a5550`; no arena-slot-prepare implementation or replay was present. The
initial main tree inspected was `42a0081a4573d2d320bd493baf903daecf3cabcb`.
No checkout, merge, rebase or push was performed.
