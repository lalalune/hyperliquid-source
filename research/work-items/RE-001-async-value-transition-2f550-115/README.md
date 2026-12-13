# RE-001: node #115 value transition 0x5a2f550 — a four-state dispatch over a value slot, its helper verdict, and its two resume guards

Task: RE-001 (#115 function map). Bounded question: what does the
whole 273-byte routine at `0x5a2f550` (FDE `0x5a2f550..0x5a2f661`)
do with its environment argument, end to end — how does the state
byte at env +0x90 select among its four arms, what exactly happens
to the binary64 value, the tag byte and the two owned fields on
each arm, and what do the state 1 and state 2 arms do instead of
returning?

- Component: node #115 value transition, one whole function end
  to end, extracted from the digest-verified work binary
  (SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
  provenance/artifacts.json path `artifacts/node/115/hl-node`):
  window `0x5a2f550..0x5a2f661` (273 bytes; FDE .eh_frame offset
  0x6fae64, CIE 0x39672c; the LSDA call-site table is decoded below).
- Claim status: observation for the window bounds, the jump
  table and its four targets, every field read/write, the
  helper call contract, the counted-field release, the guard
  shims and their message bytes, and the census; inference for
  the readings "resume guard", "completed" and "poisoned" (they
  rest on the two message strings the shims load, quoted below),
  and for calling the byte at +0x88 a "tag"
  (it is the byte the helper dispatches on and rewrites);
  unresolved for the items in records.json `not_claimed` (the
  helper's arithmetic, the release routine's internals, what the
  environment and its value denote, the forwarded second
  argument's meaning, states above 3).
- Note on evidence text: the raw disassembly excerpts are
  verbatim objdump output. Instruction mnemonics appearing in
  them are genuine instructions present in the target binary,
  not placeholders; the packet checker re-verifies sampled
  instructions byte-for-byte against a fresh objdump run and
  the raw binary.
- Relationship to earlier work: no merged or open packet takes
  this window as its subject (checked this cycle against the
  563 merged work-items and all 648 open PRs, by address and by
  topic). Two merged packets cite the routine as a callee and
  pin nothing about its body: RE-001-node115-consensus-override-
  descent lists the call at 0x5a794f2 among its subject's direct
  targets with this routine's FDE range only, and RE-001-node115-
  gossip-peer-status-report's caller excerpt contains the call
  at 0x5a61eab. The ten caller FDEs also call the sibling gate
  0x5a52790 (a conditional counted-field release); that routine
  is a separate subject and is not claimed here. This window's
  helper 0x5a2f760 is called from two of the same caller FDEs
  directly (0x5a5fd20, 0x5a86a25); it is cited here by contract
  only.

- The entry, stated literally. Arguments: rdi = environment
  (env), rsi = a second argument the window never reads except
  to forward it to the helper. The byte at env +0x90 (the state)
  indexes a table of signed 32-bit offsets at 0x938f54 relative
  to the table base; there is no bounds check in the window.
  The first four entries land inside the window — state 0 at
  0x5a2f571, state 1 at 0x5a2f60e, state 2 at 0x5a2f601, state 3
  at 0x5a2f597 — and the next table (the helper's own, at
  0x938f64) starts immediately after them. The window itself
  only ever stores the states 1, 2 and 3 (below), and its
  callers pass freshly built or previously transitioned
  environments; behaviour for a state above 3 is not pinned.

- State 0 (the value arm), stated literally. The binary64 at
  env +0x0 is copied to env +0x8. It is then compared against
  0.0 with `ucomisd`: on an ordered equality (this includes
  -0.0) the routine stores state 1 and returns 0, without
  touching env +0x10 or the tag. On any other outcome (nonzero,
  or NaN, which takes the same branch through `jne`/`jp`) the
  value is also stored at env +0x10, the byte at env +0x88 is
  cleared to 0, and the helper arm runs.

- State 3, stated literally. Control enters at 0x5a2f597, the
  middle of the state 0 arm: the copy and the tag clear are
  skipped, and the helper arm runs on whatever the earlier
  transition left at env +0x10 and env +0x88.

- The helper arm, stated literally. r15 is set to env +0x10 and
  the helper 0x5a2f760 (FDE 0x5a2f760..0x5a2fa70, shipped whole
  as helper.txt) is called with rdi = env +0x10 and rsi = this
  routine's own second argument, forwarded unmodified. The
  helper reads the byte at its argument +0x78 (env +0x88) on
  entry and rewrites that byte inside its body (store sites
  0x5a2f9c9, 0x5a2fa47, 0x5a2fa5e); what it computes is not
  modelled here. On its return:
  - true (al nonzero): state 3 is stored and the routine
    returns 1.
  - false: if the tag byte is not 3 at this point, state 1 is
    stored and the routine returns 0, releasing nothing. If
    the tag byte is 3, the counted field is released first:
    the counter cell pointed to by env +0x20 is decremented
    with `lock decq`; when the decrement reaches zero the
    destructor is called through GOT slot 0x64dfdc8
    (relocated target 0x5ce8da0) when the flag byte at
    env +0x18 is nonzero, or through GOT slot 0x64dfdb8
    (relocated target 0x5ce86d0) when it is zero. The field at
    env +0x28 is then released by a call to 0x5a52490 (FDE
    0x5a52490..0x5a52518, shipped whole as release.txt; a shared
    release routine with 82 direct calls binary-wide, cited by
    contract). State 1 is stored and the routine returns 0.

- State 1 (the completion guard arm), stated literally. The
  entry at 0x5a2f60e loads rdi = 0x64b8130 (a global cell whose
  relocated content is 0x4326c1) and calls through GOT slot
  0x64e1368, whose relocated target is the shim 0x1681e60 (FDE
  0x1681e60..0x1681e79, shipped as guard_completion.txt). The
  shim loads the pointer 0x46f2ed and length 0x47 — the bytes
  at that pointer begin with the 35-byte string "`async fn`
  resumed after completion", immediately followed by the
  panicking string below — passes its own argument along in
  rdx, and calls the common noreturn callee 0x1680e80 through
  GOT slot 0x64df6b8. The guard never returns. The caller
  leaves state 1 and the owned fields unchanged.

- State 2 enters at 0x5a2f601. The other shim at 0x1681e80
  (slot 0x64e1360) loads 0x46f310 and 0x45. Its message
  begins with the 34 bytes "`async fn` resumed after panicking".
  It takes the same global argument and also never returns.

## RE-001 follow-up for #3906

The earlier address-order reading assigned 0x5a2f61b to the
guards and 0x5a2f62f to both counted-field destructors. Both
assignments fail against the exception table. The frozen
record with SHA-256
`8b96db06644578f36d76844c96b42517378914996ab4bd024c45b9a7bf1873f9`
remains in the November review corpus.

The transition wraps the duration step in
`RE-001-async-duration-step-2f760-115`. Its FDE at 0x13a1d3c
points to LSDA 0x3e3e50. The following rows give the effect
when a call unwinds. Intervals in records.json are half-open.

| Instruction | Landing | Local effect |
| --- | --- | --- |
| Helper 0x5a2f59e | 0x5a2f641 | Call 0x5a55e70 on r15 (env +0x10), then store state 2 and resume at 0x5a2f64c |
| Destructors 0x5a2f5cd, 0x5a2f5de | 0x5a2f61b | Release env +0x28 once, jump to 0x5a2f64c |
| Normal release 0x5a2f5e8 | 0x5a2f62f | Store state 2, resume without a retry |
| Guards 0x5a2f608, 0x5a2f615 | None | Both calls lie within [0x5a2f5ed, 0x5a2f622) |
| Cleanup release 0x5a2f622 | 0x5a2f629 | Action 1, call the cleanup panic shim before a state write |
| Slot cleanup 0x5a2f647 | 0x5a2f65b | Action 1, call the same shim before a state write |

The slot drop at 0x5a55e70 spans 114 bytes (slot.txt).
Its FDE at 0x13a887c points to LSDA 0x3e774c. It checks
slot +0x78 after the helper exits. Only tag 3 reaches the flag
read at slot +8, the locked decrement through slot +0x10,
and the release of slot +0x18. These correspond to env
+0x88, +0x18, +0x20 and +0x28 respectively. On zero it calls
the same flag-selected destructor as the inline path. On
success it tail-jumps to 0x5a52490 at 0x5a55ec0. A destructor
exception at 0x5a55e93 or 0x5a55eac lands at 0x5a55ec5, calls
the release at 0x5a55ecf, then resumes. An exception from
that call takes action 1 to 0x5a55edc. All three action-1
destinations call via 0x64df4c0 (relocated to 0x1680cab).
The separate packet `RE-001-shared-release-52490-115`
covers the release body.

Run `python3 -B research/work-items/RE-001-async-value-transition-2f550-115/verify.py`
from the repository root. The verifier regenerates the excerpts
with GNU objdump 2.47, checks raw instructions, ELF frames and
relocations, and decodes both call-site tables from the pinned
ELF with the repository FDE and LSDA parsers. The exceptions
object retains raw bytes through each type-table base and all
12 rows covering 17 calls including the no-pad ranges. The
model tests inject failures at the call boundaries and include
a shared release with a failing tail callback. They exercise
conditional cleanup even for synthetic helper outcomes. They
do not establish which combinations the helper can produce
in live use, global reachability, or linked byte identity.

- The callers, stated literally. A fresh census (census.py)
  finds exactly 10 direct calls and no tail jumps to this
  routine, and no stored qword or RELATIVE addend holds its
  address. At every site the environment is a field inside the
  caller's own object (offsets +0x10..+0xc18, see callers.tsv)
  and the second argument is a caller value from a register or
  a stack slot; the callers branch on the returned byte (e.g.
  caller.txt: the caller at 0x5a794a0 tests al immediately).
  The ten caller FDEs sit in the consensus and execution caller
  set that other RE-001 packets in this tree document (among
  them the override-descent watcher and the gossip peer-status
  poll); what those callers do with the verdict beyond the
  pinned setups is their own packets' subject, not this one's.
