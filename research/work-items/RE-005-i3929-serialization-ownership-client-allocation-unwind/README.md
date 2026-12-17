# RE-005 #3929: ClientBlocks allocation-failure ownership

- Component: serialization; outbound ClientBlocks decoder cleanup.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`, coordinator/w10 snapshot.
- Status: new static exception-edge and register-provenance proof. No Rust
  reconstruction, matched-byte credit, registry edits or gate changes.
- Authorship: independent MIT checker and documentation, using the existing
  MIT `tools/fde_extents.py` parser. Static inspection only.

## Gap and overlap

The ClientBlocks decode-ownership packet explicitly leaves allocator failure
and general unwinding open. It already identifies normal allocations, output
owners and release helpers; those findings are credited, not claimed anew.
The prior worker exception-edges packet covers attachment vector `0x5824840`,
not this enclosing decoder. The catalogue registers `0x5a437d0` in
`dep-rust-core-01.json` and `0x5a50110` in `fp-node-runtime.json`; neither is
reimplemented here. README searches for this decoder's three landing pads found
no preceding ownership proof. The seed catalogue has no inferred address seeds.

Saved worker commit `e731606ed21c57ae4ae2ed6fc1250ed7d225edb7` contains the
client-adapter packet, but that directory is absent from this supplied snapshot.
Its original evidence remains in that commit, untouched. This packet does not
restore, amend, or repeat its 74-byte comparison. No networking or branch refresh
was performed. Scope is restricted to the new directory containing this README.

## Evidence and new result

All coordinates are original ELF VAs, ends exclusive. Actual `.eh_frame`
parsing gives decoder `0x4fbad90..0x4fbb008` (632 bytes), LSDA `0x386924`.
`observations.json` records the FDE, body digest, all nine LSDA rows, all normal
and exception CFG edges, relocation addends and cleanup register states.
`instructions.tsv` is the complete bounded instruction export. The LSDA's 61
meaningful bytes are preserved as hex; alignment padding is excluded.

| Protected call | Landing pad | Resource obligation |
| --- | --- | --- |
| `0x4fbaed0` attachment reader | `0x4fbafbe` | release existing block owner |
| `0x4fbafa4` block allocation failure handler | `0x4fbafef` | drop stack block value, without owner decrement |
| `0x4fbafb6` attachment-owner allocation failure handler | `0x4fbafc3` | drop pending attachment vector, then release block owner |
| `0x4fbafcb` pending-vector drop | `0x4fbafe9` | secondary cleanup termination route |
| `0x4fbafdb` block-owner release | `0x4fbafe3` | secondary cleanup termination route |
| `0x4fbaff5` stack-block drop | `0x4fbb002` | secondary cleanup termination route |

The first three rows have action zero (cleanup). The last three use action 1,
whose action record is signed filter -1, next action zero, with an empty
exception-specification list. All three secondary landing pads use slot
`0x64df4c0`, R_X86_64_RELATIVE to `0x1680cab`.

The first allocation reserves `0x368` bytes. Its null-result arm redefines r14
at `0x4fbaf95` as **rsp+0x58**, the start of the stack-resident block value after
the two count words. The failure handler receives `(8, 0x368)`. If it unwinds,
the landing pad passes that stack address directly to `0x5a50110`; it does not
treat r14 as an Arc allocation or decrement it. If it returns unexpectedly,
control reaches `ud2` at `0x4fbafbc`.

The second allocation reserves `0x28` bytes, after attachment decoding succeeds.
Its failure handler receives `(8, 0x28)`. At its landing pad r14 instead denotes
the prior block owner: either the allocation returned for this decode or the
owner forwarded by the block-result arm. `0x4fbafc6` passes **rsp+0x48** to
`0x5a437d0`, dropping the pending attachment vector stored at offsets +16/+24/+32
of that temporary count-prefixed object. On normal return, control falls through
to the atomic decrement of `[r14]`. The zero transition passes the saved owner
slot **rsp+0x18** to `0x5a8d7c0`, via relocation slot `0x64e4f98`. The temporary
vector is therefore cleaned before the block owner; treating both allocation
failures as an identical owner-release route would dereference a stack value as
an owner header on the first route.

The two failure handlers bind through `0x64df490 -> 0x141e251`; allocation calls
bind through `0x64df480 -> 0x6355830`, both type-8 relocations. The LSDA does not
assign landing pads to the two allocation calls themselves. The claims concern
exceptions from the subsequent failure-handler calls, not an assertion that
allocation returns null or the handler actually throws in this build.

## Replay and controls

From repository root, with the authenticated target, Python, Capstone 5.0.7 and
pyelftools installed:

```sh
python3 -B research/work-items/RE-005-i3929-serialization-ownership-client-allocation-unwind/replay.py
sha256sum -c research/work-items/RE-005-i3929-serialization-ownership-client-allocation-unwind/MANIFEST.sha256
```

No required arguments. `--write` regenerates the two deterministic exports.
The checker parses the real FDE, requires complete decoding, validates every
LSDA boundary and every protected call, and propagates r14 provenance through
normal and exceptional CFG joins using SysV callee-saved preservation. Exact
operand and relocation checks anchor the cleanup arguments and targets.

There are 27 half-open LSDA boundary checks and 75 corruption controls: six
redirected exception bindings, a deliberately false stack/owner definition,
truncated code, changed release relocation, five instruction mutations, and all
61 truncated LSDA prefixes. These controls bypass the whole-image hash check.
The boundary tests validate interval selection, not dynamic exception behavior.
A first checker run exposed a fabricated fallthrough past the final termination
call; the graph now makes its explicit nonreturn assumption below. No failure
was suppressed. The complete raw transcript is checked on ordinary replay.

## Verification and limitations

`make doctor verify` ran with verbose output in `work/worker3-doctor-verify.log`.
Doctor completed and artifact/import checks passed, but **verify failed**:
`verify_packets: Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
This is in the untouched base outside this assignment. No bypass or repair was
made. Focused replay, this packet's manifest and `git diff --check` pass; exact
output and tool versions are in `offline.log`. Full suite/catalogue remain the
coordinator's responsibility. No inventory/literal interpretation was changed;
`make reproduce` is not applicable. No builds or target execution were performed.

This is a conservative conditional static model: branch predicates are joined,
all protected calls may unwind, slots are assumed loader-established and
immutable, and SysV r14 preservation extends through conforming unwinding.
`_Unwind_Resume` at `0x63f0a50` and the three secondary termination calls are
assumed nonreturning. Their implementations/personality semantics are not proved
here. Calls to allocation-failure handlers retain their normal edge to the actual
`ud2`, avoiding an additional nonreturn assumption for those calls.

Existing helper-body semantics supply context; this packet does not recover
those helpers, prove concurrent lifetime invariants, or determine whether any
failure path is dynamically reachable. Native source types and complete callee
closure remain open. Code inspection covers one complete 632-byte FDE; there is
**no compiled-code comparison denominator, no normalization and no identity
claim**. Next: reconstruct the complete decoder with its result-union layout and
these distinct cleanup obligations, retaining all outbound dependencies.
