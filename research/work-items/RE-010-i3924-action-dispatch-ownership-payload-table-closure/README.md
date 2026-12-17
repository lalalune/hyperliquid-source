# RE-010 #3924: arm-75 payload table transitions and preparation cleanup

Component: action-dispatch. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `70484220dc374644d39946d3923538ce90712c7b`.
Final fetched reference is recorded in `offline.log`. New MIT-authored checker.
All addresses are linked ELF VAs; extents are end-exclusive. Static-only,
offline replay; no captured instructions are executed or emulated.

## Bounded question and result

The preceding parser-error-edges packet resolved parser error destruction but
left preparation's fourth-argument slot `+0x20` unclassified. This packet traces
that argument through both payload clones in **all three arm-75 handlers**.
For the five concrete tables below, the post-clone target set is exactly
`0x161bce0`, `0x161bc50`, `0x161cf00`: a no-op and two reference-counted buffer
cleanup routines. These are payload ownership operations, not extra action
handlers. The preparation callback is not an arbitrary business callback for
these table identities.

**Conditional scope:** the proof starts with a payload whose table is one of
these five observed tables and with normally returning clone calls. It does
not establish that all arm-75 payload producers use this set. No exhaustive
runtime indirect-call target claim follows. This closes the table/copy
dependency for those concrete inputs, not every producer or the full helper
semantics.

## Original observations

| Input table | Slot-zero clone | Table after either clone | Preparation slot +0x20 |
| --- | --- | --- | --- |
| `0x6403fc0` | `0x161bd20` | `0x6403fc0` | `0x161bce0` |
| `0x6404008` | `0x161bcf0` | `0x6404008` | `0x161bc50` |
| `0x64040c0` | `0x161c5d0` | `0x6404008` | `0x161bc50` |
| `0x64040e8` | `0x161c620` | `0x6404008` | `0x161bc50` |
| `0x6404170` | `0x161cf40` | `0x6404170` | `0x161cf00` |

Each row has five contiguous R_X86_64_RELATIVE method entries. Replay retains
all five addends and the original 40 file bytes, which are relocation backing
bytes rather than already-relocated pointers. The two middle promotable
cloners have two ordinary return paths: one writes the shared table directly;
the other delegates to `0x161bec0..0x161bfe8`. Both ordinary output paths in
that helper write the same shared table, including its deallocation tail exit.
The cloned object's first qword is therefore not always the original table.
Using input-table slot `+0x20` after cloning would misclassify these two cases.

| Copy | Handler FDE | Second clone call | Preparation call → FDE |
| --- | --- | --- | --- |
| central | `0x2c33880..0x2c343a9` | `0x2c33f10` | `0x2c34032 → 0x2c36330..0x2c36762` |
| timed | `0x5577ed0..0x55788d8` | `0x55784d7` | `0x55785f9 → 0x557cfa0..0x557d3d2` |
| recording | `0x55774c0..0x5577ec8` | `0x5577ac7` | `0x5577be9 → 0x557d3e0..0x557d812` |

The central first clone is inline at `0x2c33a00`. The other two call the
separate FDE `0x567a040..0x567a320`, whose payload clone is at `0x567a1a9`.
Both forms obtain the table from input+0x60, pointer from +0x68, length from
+0x70 and storage from +0x78. They call slot zero with the storage address,
pointer and length, and a 32-byte output object. The outlined helper copies
that result to output+0x60; that store dominates its only ordinary return.
It is a payload clone helper boundary, not a second action handler boundary.
The remaining string allocation and exceptional paths in that helper are
not reconstructed here.

The first result is saved at central rsp+0x40, or timed/recording rsp+0x30.
Each handler checks that its length is at most 0x400 before calling its clone
slot again. Replay checks this load/branch and the call arguments. It then
tracks all 32 output-byte identities through the straight-line MOV/LEA block
into the preparation argument at central rsp+0x2e0 or timed/recording rsp+0x300.
The second clone dominates the preparation call in each local normal CFG.
The first clone/copy dominates the second; explicit intervening stack stores
do not overwrite the saved 32-byte header.

Preparation preserves RCX in RBX and does not directly overwrite that object.
Its normal error tail at start+0x123 and cleanup-block call at start+0x421 both
load the table's +0x20 slot and pass object+0x18, [object+8], [object+0x10].
The cleanup block is outside entry-rooted normal reachability; LSDA reachability
is still unproved. The table proof classifies that site's operand if reached.

The three final targets have actual FDEs:

* `0x161bce0..0x161bce1`: one RET.
* `0x161bc50..0x161bcda`: decrement the storage reference count at +0x10;
  on the final reference, release its buffer and the 0x18-byte owner.
* `0x161cf00..0x161cf36`: decrement the count at +0x20; on the final
  reference, conditionally release the buffer and release the 0x28-byte owner.

Both owning routines use slot `0x64df4a0`, relocation addend `0x635de30`.
Allocator implementation, exceptional cleanup and reference-count concurrency
semantics are not closed by this packet. The `bytes::Bytes` interpretation is
supported by the existing licensed dependency comparison in
`RE-002-node115-rust-bytes-storage-references`; the table/layout/edge claims
above are checked against this target independently of that packet's labels.
Original Rust type and method names are not proved by naming similarity.

## Replay and controls

From repository root:

```sh
python3 -B research/work-items/RE-010-i3924-action-dispatch-ownership-payload-table-closure/replay.py
(cd research/work-items/RE-010-i3924-action-dispatch-ownership-payload-table-closure && sha256sum -c MANIFEST.sha256)
```

The no-argument replay reads only, performs no network access, does not build,
and does not change tracked files. `--record` is an explicit authoring-only
option for the two raw evidence files. It needs Python, Capstone, pyelftools,
the authenticated target and repository `tools/fde_extents.py`; it does not
import another evidence packet's checker or outputs.

`observations.json` records all 16 exact FDE extents, file offsets, FDE/LSDA
coordinates, body SHA-256s, table relocation addends and the three call paths.
`selected.tsv` retains 179 original instruction encodings and Intel operands.
All bytes in each FDE are decoded and internal direct branch landings checked.
No operand is masked or normalized. This is not whole-body byte equivalence.
Normal CFGs treat calls as returning and terminate indirect jumps; no LSDA
edges are invented. MOV/LEA byte provenance is static copy analysis only.
SysV callee preservation, well-formed inputs, and no hidden mutation of the
caller-owned headers by unrelated helpers are assumptions.

35 in-memory negative controls reject: ten clone/drop relocation substitutions,
fifteen first-copy/second-clone/argument/callback operand mutations, three
truncated handler FDEs, and seven clone-output table-reference changes. The
original evidence passes again after all controls are restored. The controls
test the proof's predicates, not behavior under malformed live inputs.

## Overlap, verification and remaining gaps

The previous two worker packets, transfer-handlers, the component/seed records,
and latest-main files were inspected before writing. `seed-candidates.json`
has no inferred address seeds. The existing dependency reference packet covers
individual clone table references but not this two-clone handler-to-preparation
path. Latest-main address searches found no RE-010 README covering these two-clone
transitions or helper `0x567a040`. The multisig `RE-010-i3912-payload-owned-checks`
packet already tests the borrowed table at a different receiver and explicitly
leaves other ownership modes open; it is corroboration, not new credit here.
The newly fetched `RE-010-node115-dispatch-high-timed-evm-guard` packet ends
at the timed handler and specifically leaves its conversion at `0x5577efa`
for follow-up. This packet traces that boundary through the separate clone
helper and into preparation. No existing packet or source is modified.

`make doctor verify` and `make -j2 reproduce` passed. Exact focused commands,
output, reference revision and tool versions are retained in `offline.log`.
Full suite and catalogue validation remain the coordinator's responsibility.
No failed focused check was bypassed. One initial inventory search returned
status 1 because no ownership-named packet existed on fetched main; this was
not a validation failure.

Not implemented/measured: Rust reconstruction, code identity, all input table
producers, all bytes ownership methods, full clone-helper semantics, allocator
closure, unwind/LSDA behavior, and whole-component identity. The denominator
is 16 inspected FDEs and six classified preparation sites under five table
inputs; it is not a function-coverage or completion percentage. No gate change.
Next: bind concrete arm-75 decode/construction producers to these input tables,
then determine whether additional table identities must enter the target set.
