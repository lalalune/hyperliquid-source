# RE-006 #3915: removed-order result collection owns fresh output storage

Component: orderbook. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `96aba0df33c99ea808214a1a19291ffd336b2ae8`.
Initial fetched main: `42a0081a4573d2d320bd493baf903daecf3cabcb`.
Precommit fetch succeeded at `5314014a39a990d727d798ec75f5d1102739ea9f`;
repeat README searches found no collector/edge semantic packet. The fetch
reported an upstream non-fast-forward update; this worker did not push or
rewrite any commits.
Static observations plus a bounded independently authored Rust model; no gate,
source identity, target execution, or whole-function equivalence claim.

## Resolved question and overlap

The release-dispatch packet left result-builder ownership open. In its small
unlink wrapper, `0x58e1b0c` calls `0x58eb380` with RDX pointing to removed order
`rsp+0x3a0`. The builder constructs a slice cursor from **order +0x58 pointer
and +0x60 element count**, then invokes `0x5b83370`. That collector builds a
**separate vector of 0xa8-byte results**. It neither transfers the input slice's
allocation into its returned vector nor deallocates that input in its own body.
This closes the collector-side ownership dependency; callback aliases and
complete builder semantics remain open.

There is a material two-phase cursor distinction: before its first accepted
result the collector advances the supplied cursor; afterward it copies the
iterator and advances only its local cursor. Thus the supplied cursor stops
just past the first accepted element, even when later elements are visited.
This cursor belongs to the builder's stack, not the removed order itself.

Main-tree searches for `5b83370`, `58eb6e8` and `5944560` found census/xref
leads, not a semantic reconstruction of this collector. The existing
`RE-001-node115-loc-edge-58eb911` covers a different builder arithmetic branch.
The existing cancel-unwind/release-dispatch packets establish the enclosing
order cleanup; they are prerequisites, not new results here. The catalogue
seed-candidates file has no inferred address seeds. No inventory or literal
analysis is used, so `make reproduce` is not required.

## Original evidence and control flow

All coordinates are original ELF VAs. `records.json` retains 122 decoded
instructions covering the complete **532-byte FDE**
`0x5b83370..0x5b83584`, FDE record `0x13c1718`, CIE `0x103d604`, LSDA
`0x3f8bc0`; all ten direct branches and every call are recorded. Selected
builder and unlink windows are retained with their owning FDEs, hashes and
LSDA records. Decoding begins at each FDE start. These are bounded raw records,
not whole-node disassembly. No incoming-xref completeness is claimed.

1. Builder `0x58eb6b1..0x58eb6e8` loads the order's pointer/count, computes
   end = pointer + count*8, and stores cursor/end plus three context pointers
   in stack scratch. It passes output `rsp+0x68` and iterator `rsp+0x20`.
2. Collector `0x5b833b0..0x5b833d3` compares cursor to end, advances cursor
   by eight **before** callback `0x5944560`, and rejects exactly the result
   first-qword sentinel `0x8000000000000000`. The equality is not a generic
   signed-negative test. All-empty/all-rejected input returns `(0,8,0)`.
3. The first accepted result requests `0x2a0 = 4*0xa8` bytes through RELATIVE
   slot `0x64df480`. After a nonnull result, memcpy slot `0x64df508` copies
   0xa8 bytes. Capacity/pointer/initialized-count become `(4,new_pointer,1)`.
   Relocation records for these indirect calls are preserved; allocator and
   memcpy implementation contracts are assumed, not reconstructed here.
4. `0x5b8341b..0x5b83454` copies the remaining 40-byte iterator into local
   storage. `0x5b83469..0x5b83488` advances the local cursor and applies the
   same callback/sentinel rule. Rejected results do not grow or publish.
5. Accepted results grow only when length equals capacity. At `0x5b834ae`,
   helper `0x5963a10` receives reserve-one, alignment 8 and element size
   0xa8. Then `0x5b834b8..0x5b834d8` copies to pointer+length*0xa8 and
   increments initialized length **after** the copy. The growth policy beyond
   the initial capacity is deliberately not inferred.
6. At normal return the vector triple is written to the caller's output. In
   builder `0x58eb792..0x58eb7a4`, that triple is transferred to output +0x30,
   +0x38, +0x40. This is distinct from input order +0x58/+0x60.

## Exception ownership

The replay ties actual decoded calls to half-open LSDA ranges, tests both
endpoints, and enumerates cleanup CFGs to `_Unwind_Resume` assuming cleanup
calls return. Action numbers are retained without personality interpretation.

| Call | Selected local cleanup |
| --- | --- |
| First callback `0x5b833c6` | No local landing pad; no initialized output vector yet |
| Raw allocator `0x5b833da` | No local landing pad; do not assume allocator can unwind safely |
| Null-allocation error handler `0x5b8353a` | Pad `0x5b8355a`: pending first result at rsp+0x68 via `0x5b1e430`, then resume |
| Later callback `0x5b83478` | Pad `0x5b83569`: initialized vector at rsp+8 via `0x5b24900`, then resume |
| Grow `0x5b834ae` | Pad `0x5b83542`: pending result at rsp+0x110 via `0x5b1e430`, then initialized vector via `0x5b24900`, then resume |
| Builder collector call `0x58eb6e8` | Pad `0x58eb951`: prior builder allocations; no returned-vector cleanup |
| Next builder helper `0x58eb6ff` | Pad `0x58eb947`: returned vector at rsp+0x68 via `0x5956600`, then prior builder allocations |

The later builder bounds-failure call `0x58eb8ed` selects `0x58eb95b`, also
retained as an LSDA witness. Full cleanup/destructor and callback internals are
not established by these call edges. Cleanup-abort calls outside listed LSDA
ranges are explicitly recorded with a null row, not invented coverage.

## Replay, model and controls

From repository root, with the authenticated ELF and installed offline tools:

```sh
python3 -B research/work-items/RE-006-i3915-orderbook-ownership-result-collector/replay.py
(cd research/work-items/RE-006-i3915-orderbook-ownership-result-collector && sha256sum -c MANIFEST.sha256)
make doctor verify > work/worker21-doctor-verify.log 2>&1
```

Default replay does not modify tracked files. It reads original ELF bytes and
writes temporary Rust builds only under ignored `work/`, removing them afterward.
`--capture` is the explicit evidence-authoring mode. Tools: Python 3.12.3,
Capstone 5.0.7, GNU objdump 2.42 for independent initial inspection, rustc
1.95.0 (59807616e 2026-04-14), edition 2021, test opt-level 2. Parser hashes
are pinned in inputs.json. No external Rust crates or Cargo dependency graph;
only this packet's MIT-authored model is compiled. Builds run sequentially.

`checks.txt` retains actual replay output: 56 decoded-operand corruption
controls independent of target/window hashes; eight LSDA call witnesses with
32 endpoint controls and eight changed-pad controls; complete collector branch
boundary checks; and the pending-versus-published cleanup call sequences.
Five Rust tests cover all 1,023 skip/value patterns of lengths 0..9, 1,538
callback-unwind cases of lengths 1..7, first-allocation error, growth error at
the fifth accepted value, and exact sentinel boundaries. Two compiled model
mutants (advancing the supplied cursor in phase two; initial capacity three)
fail the tests as expected. The model abstracts callback results and allocation
outcomes. Its oracle is the recovered invariant, **not captured execution**.
No normalized byte comparison, native ABI implementation, allocator identity,
or complete function/source equivalence is measured.

Initial capture correctly rejected an unlisted cleanup-abort LSDA call and a
caller window starting inside an instruction. Recording absent LSDA coverage
and correcting the window to `0x58e1af2` resolved those authoring failures.
`make doctor verify` passed before authoring (9,656 manifests / 70,569 entries).
Full suite and catalogue remain coordinator-owned; no gate changes requested.

## Remaining gaps

`0x5944560` callback semantics/aliasing, element/vector destructor closure,
allocator/error-handler contracts, complete result-builder behavior and its
other callers remain unresolved. The input-to-output proof assumes valid slice
bounds, disjoint native output storage and SysV callee-saved registers; it does
not establish arbitrary alias freedom or rollback after unlink. Next concrete
question: resolve the callback's sentinel-producing lookup and determine which
nested fields of each 0xa8-byte accepted result own allocations.
