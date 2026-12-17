# RE-012 #3911: RPC body-timer construction ownership handoff

Component: transport. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `2bfd39f4d4f29c7313b41d850379a0babaa3ed9e`; fetched main
revisions are retained in validation.txt. Static observations and a bounded
ownership interpretation; no implementation, identity or gate claim.

## Distinct question and result

The earlier codec-unwind and timer-guard-alias packets resolve cleanup after
completion. This packet closes the construction-side dependency: which object
must the frame poll destroy when runtime-context checking, TLS initialization,
or the first operation/timer poll unwinds? The existing client-deadlines packet
matches the small drop helpers, but does not compose these RPC caller edges.
Latest-main README searches for these four caller coordinates found no packet:
`5ab5ad8`, `5ab5aa2`, `5ab5224`, `5ab5381`. The current transport inventory
still records the full 6,077-byte RPC poll as an extent mismatch. Seed candidates
are empty; neither seeds nor nearby exported symbols establish boundaries.

Three stages are distinguished by actual call-site exception metadata:

| Stage / selected calls | Landing pad | Release before common state cleanup |
| --- | --- | --- |
| Conversion 0x5ab51cd | 0x5ab5aa0 | None |
| Clock 0x5ab51e5, context acquisition 0x5ab5224, overflow constructor 0x5ab5283 | 0x5ab5ac4 | None in this caller |
| Context-check failure call 0x5ab599e | 0x5ab5ad8 | Handle at stack +0x38 via 0x5cf1ce0 |
| TLS initialization 0x5ab53d0, operation poll 0x5ab53f8, timer poll 0x5ab5421 | 0x5ab5aa2 | Sleep at frame +0x170 via 0x5a423a0 |

All four cleanup entries reach the store at 0x5ab5af4. Its subsequent wrapper
state suppression and wire release are established by the earlier packets,
not counted as newly proved paths here. The distinction matters: the failure
inside acquisition has no returned local handle to release; the later context
check owns one, while post-transfer failures own the whole sleep.

## Binary evidence and field composition

Original ELF VAs; code file offsets are VA minus 0x1000. Checked FDEs are
`[0x5ab4390,0x5ab5b4d)`, `[0x5a423a0,0x5a42400)` and
`[0x5cf1ce0,0x5cf1d0b)`. The first two have LSDA; the last has none.
The parser verifies the identity VA/file mapping of `.gcc_except_table`.
observations.json contains eight compact instruction windows with original
bytes, the three FDE records, relocation bindings, 15 LSDA edges and four
cleanup paths. Analysis is complete for these selected relationships, not for
the poll or its transitive call graph.

At 0x5ab522a/0x5ab522f the returned RAX/RDX pair is saved at stack +0x38/+0x40.
The low tag bit selects context +0x240 versus +0x160; comparing its +0x90 word
to 1,000,000,000 branches to 0x5ab598b. That branch retains the stack-local pair
and its exception path passes its address to the handle destructor.
The successful path stores the pair at stack +0x50/+0x58 and tag 2 at +0x60.
An alternate constructor receives stack +0x50 and zero in ESI. Its internals
and arithmetic reachability are outside this packet.

The three fields move to stack +0xc0/+0xc8/+0xd0; two calls through R15 copy
0xb8 bytes via stack +0x200 to frame +0x170. R15 comes from slot 0x64df508,
whose actual R_X86_64_GLOB_DAT symbol is `memcpy`, not a guessed relative
function pointer. Both complete calls lie within `[0x5ab5289,0x5ab53c9)`, an
LSDA interval with landing pad zero. There is no other call in the checked
transfer interval. Afterward R15 is explicitly reset to frame +0x170.
Thus the cleanup helper's +8 pointer and +0x10 timer compose to frame +0x178
and +0x180, the same fields used by the completion-side alias packet.
This is an ownership handoff interpretation, not a claim that memcpy itself
implements Rust moves or that zero landing-pad metadata proves arbitrary
foreign exceptions impossible.

Both small helpers select one of the same RELATIVE callback slots by the tag
byte and decrement the referenced allocation count. Nonzero counts bypass the
callback. The handle helper returns after that operation; the sleep helper
always continues to timer helper 0x5a52490. If either zero-count callback in
the sleep helper unwinds, its LSDA routes to 0x5a423e3, which calls the timer
helper before resuming the exception. A failure of that cleanup reaches
0x5a423fa and slot 0x64df4c0 (0x1680cab), with action 1. The caller's cleanup
calls similarly have separate action-1 landing pads. This records their
metadata and target, without claiming transitive semantics of that target.

## Reproduce and controls

From repository root on Linux, with Python, Capstone and pyelftools installed:

```sh
p=research/work-items/RE-012-i3911-transport-ownership-timer-handoff
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Default replay only reads tracked files and compares fresh observations.
`--record` is an explicit authoring mode. The shared MIT LSDA/FDE parser hashes
and tool versions are in validation.txt. No captured execution, emulation,
network, compilation or services are used by replay. There are no masks.
Twelve corruption controls bypass digest and saved-output checks: ten change
instruction operands/branches; two shorten a call-site end by one byte and
move a landing pad into an instruction. Structural checks reject all twelve.
Positive boundary controls require exact FDE ends, complete linear decoding,
aligned evidence windows, unique half-open EH intervals and whole-call
containment. Cleanup paths are traversed statically to the common state store.

## Results and remaining gaps

Three FDEs, 15 selected exception edges, four cleanup paths, two imported copy
calls and twelve rejected mutations. These are proof counts, not coverage or
identity credit. `make doctor verify`, replay, manifest and whitespace checks
passed; exact logs/hashes are in validation.txt. Inventory/literal generation
was not changed or reinterpreted; no make reproduce run is claimed. Full suite
and catalogue validation remain assigned to the coordinator.

No Rust implementation or compiled byte comparison was added. This proof assumes
valid constructed runtime-handle tags (0/1), ABI-preserved registers and the
observed setup path. The context-acquisition and alternate-constructor internals,
shared-reference callbacks, timer internals, dynamic error destruction, complete
unwind/action semantics and full poll identity remain open. Next: incorporate
this staged construction and exception graph into a complete Rust poll candidate
without conflating stack-local handle cleanup with frame sleep cleanup.
