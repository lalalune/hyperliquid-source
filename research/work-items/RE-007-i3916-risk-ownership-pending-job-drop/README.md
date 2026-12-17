# RE-007 #3916: pending mark-job result destruction and unwind ownership

Component: risk; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `e4a249c1790fe674eb50c0ed98ea757c9b9044fc`. Static observations
and explicitly identified layout inferences only. No implementation or gate claim.

## Question and overlap

The earlier worker-dispatch packet closes the outer scheduling closure wiring;
the fold-unwind packet closes the element fold's exception ownership. Neither
establishes destruction of the join's pending right-hand job. This packet follows
that job to the complete helper `[0x29e0d90,0x29e0ede)` and its local unwind table.
Initial fetched main was `42a0081a4`; the successful pre-commit fetch reached
`5314014a3` and again found no dedicated packet Markdown analysis for this helper.
The server reported a forced update of origin/main; no local history was rewritten.
At the initial revision, its packet Markdown search for `29e0d90`,
`29ea530`, `2e4bc60` found no dedicated semantics. Existing `2a153d0` mentions
only identify a caller of the recursive helper.

The byte registry **already** includes `node115-i3929-hse-29e0d90`, a vendored-crate
relocation-qualified StackJob drop match, backed by the same-extent census.
This packet adds no byte coverage: it supplies the previously missing ownership,
call-site and local unwind interpretation for this mark-collection dependency.
The #115 seed catalogue contains no inferred address seeds. No literal or
inventory analysis is changed/interpreted; `make reproduce` is not needed.

## Observations

All addresses are original ELF VAs. The target digest, actual FDE address,
334-byte body hash, complete decode count (98), 14 direct branch destinations,
LSDA bytes and all five call-site associations are in `observations.json`.
`selected.tsv` retains ownership-changing instructions and guards with raw bytes;
it omits routine prologue/epilogue and padding. No operand normalization is used.

The join FDE `[0x2951bf0,0x2952242)` initializes the job tag at `rsp+0xb0` to zero.
At `0x2951cf3..0x2951d0b` it writes the callback address `0x2a153d0` and that same
job pointer into a queue entry. The cleanup call at `0x29521ca` passes
`rsp+0xb0` to the drop helper. This establishes a specific owner, not just a
nearby call or a symbol guess. The callback FDE `[0x2a153d0,0x2a156b9)` reads
job `+0x20`, clears that slot before recursively calling `0x29f9d30`, and on its
success path writes tag 1 plus three result qwords at `+8,+0x10,+0x18`.
The replay checks these selected edges/instructions and full context body hashes;
it does not claim complete callback or join control-flow recovery.

Let J be the helper's input pointer. Its complete ordinary paths are:

* If `[J+0x20] != 0`, first write 8 to `[J+0x38]` and zero to `[J+0x40]`.
  These are observed slice-like pointer/length resets; no deallocator is called
  for this capture. The field at `+0x20` itself is not cleared by this helper.
* Test the entire 64-bit tag `[J]`. Zero returns without reading a result pointer.
  For a nonzero tag, compare its **low 32 bits** to 1. Equal selects the list path;
  other values select the dynamic-payload path. The machine would therefore
  classify `0x100000001` as list, but this is not a claim that such tags are valid.
* List path: head `[J+8] == 0` returns without loading the length. Otherwise load
  `[J+0x18] - 1` using wrapping machine arithmetic. For each head H, read next
  from `[H+0x18]` and update `[J+8]`. A nonnull next gets backlink `[next+0x20]=0`;
  a null next clears tail `[J+0x10]`. Store the decremented length in `[J+0x18]`.
  If capacity `[H]` is nonzero, deallocate pointer `[H+8]`, byte size
  `capacity*24` modulo 2^64, flags zero. Always deallocate H with size 40 and
  flags zero. Advance to next; decrement the working length before the next
  iteration. No element destructor is called. The tag is not reset.
* Dynamic path: data pointer `[J+8]`, metadata pointer `[J+0x10]`. Call metadata
  slot 0 with the data pointer if that slot is nonzero. Then read size at metadata
  `+8`. Size zero returns; otherwise read alignment at `+0x10` and tail-call the
  deallocator. The flag is `tzcnt(alignment)` when alignment is greater than size
  **or** alignment is at least 17, and zero otherwise (unsigned comparisons).
  For valid power-of-two alignments this is the familiar threshold above 16;
  validity of the metadata is assumed, not checked by the helper.

All three GOT references and the list's register-held allocator resolve through
one symbol-zero `R_X86_64_RELATIVE` record: slot `0x64df4a0` -> `0x635de30`.
Calling this a sized deallocator follows the established allocation argument
pattern; this packet does not analyze its implementation.

### Local unwind ownership

CIE LSDA encoding is `0x1b`; LSDA at `0x24bb44` uses omitted LPStart/type table,
ULEB128 call-site entries and three action-zero rows:

| Protected range | Landing pad |
|---|---|
| `0x29e0d90..0x29e0e67` | none |
| `0x29e0e67..0x29e0e6c` | `0x29e0ea9` |
| `0x29e0e6c..0x29e0ede` | none |

Only the dynamic destructor call `0x29e0e6a` has a local cleanup. Its landing pad
saves the exception in rbx, reloads size/alignment from the same metadata,
skips free for size zero, otherwise uses the same pointer and flag formula,
and calls `0x63f0a50` (resume) with the saved exception. It does not invoke the
destructor again. The two list frees and dynamic cleanup free have no local
landing pad; this is not an assertion that any callee can or cannot unwind.

## Replay and verification

From repository root, with Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33:

```sh
python3 research/work-items/RE-007-i3916-risk-ownership-pending-job-drop/replay.py
sha256sum -c research/work-items/RE-007-i3916-risk-ownership-pending-job-drop/MANIFEST.sha256
```

No-argument replay authenticates #115, decodes the FDEs, checks the ownership
contract/branches/relocation/LSDA and compares deterministic output to committed
observations. It writes no tracked files. `--write` regenerates only this new
packet's observations/excerpt. The existing mark-collect ELF reader is reused
under the repository license and its digest is recorded. GNU objdump 2.42,
Intel syntax, was used for initial bounded static inspection.

Fifteen controls mutate only in-memory copies: wrong tag, next backlink, tail,
length slot, vector stride, node size, alignment threshold/condition, capture
sentinel, truncated/wrong-encoding LSDA, missing landing boundary, shortened
FDE and two non-FDE starts. Null-head, zero-capacity, zero-size, absent dynamic
destructor, list termination and normal/unwind flag guards are directly checked
in the target instructions; these are static boundary proofs, not target runs.

`make doctor verify` passed with verbose output at `work/worker23/doctor-verify.log`:
analysis ready, exact rebuild not ready; 39 imported files and pinned repositories,
9660 existing manifests / 70599 entries verified, one grandfathered row. Focused
replay output is retained in `offline.log`. Final `make -j2 verify` also passed
(9661 manifests / 70604 entries). The unchanged mark-collect verifier passed
and still reports five unmatched FDEs / 4059 target bytes; its output is appended
to `offline.log`. `git diff --check` passed. Full suite/catalogue remain assigned
to the coordinator. No captured execution, builds, network services or shared
file edits occurred. Rust implementation and two-build measurement: not performed.

## Remaining gaps

This completes the bounded pending-job drop/cleanup ownership analysis, not
scheduler identity. Dynamic vtable target identities and payload types remain
runtime-dependent; allocator internals, join exception handlers, latch/queue
semantics and concurrent reachability are not proved. List field names and
StackJob/type attribution remain inferences supported by the existing dependency
match and observed layout. No malformed-memory behavior is proposed as a valid
input contract. All five mark-collect extent mismatches remain unchanged.

Next: resolve the join's other result cleanup helpers `0x29ea530` and `0x2e4bc60`
and their LSDA selection, keeping dynamic payload dispatch explicitly open.
