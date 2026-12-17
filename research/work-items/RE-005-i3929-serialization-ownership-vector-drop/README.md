# RE-005 #3929: initialized attachment-vector destruction and pending ownership

- Component: serialization / client-block attachment decoder outbound ownership.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `405ae726c6da5319300d095f1bc7c76989a2d13a`.
- Reference main at initial inspection: `42a0081a4`; final fetch in freshness.log.
- Status: static observations with ABI/valid-allocation assumptions. No gate change.
- Scope: complete destructor FDE `0x57d8340..0x57d8440`, its LSDA,
  attachment-vector caller `0x5824840..0x5824b5b`, and growth wrapper
  `0x5962770..0x59627d4`. Addresses are original ELF VAs, ends exclusive.

## New proof and prior work

The preceding exception-edges packet explicitly left the initialized-vector
helper and pending-versus-inserted element distinction open. This packet closes
that static ownership question, including both loops, outgoing slot bindings,
exception routes, header writes and the insertion boundary. It does not claim
the helper as newly implemented: current main already registers its 256 bytes
as a raw-equal Rust core/alloc layout comparison in
`research/byte-windows/dep-rust-core-02.json`, ID
`node115-w20-unattributed-b-57d8340`, allocated to foundation. Original node
source types remain unknown. The registry's body hash is independently recovered
as `aeef61fda8723de7e48bba2e6fbc227b32dcb31c8d44397461d0594881265f3b`.

Overlap review included that registry entry, collections-peer-relocations,
client-block-success-grammar, attachment-reader-state, metered-composition,
vec-decoders-and-encoders-wave3 and both local predecessor ownership packets.
The seed catalogue is digest-bound and contains no inferred seeds. Main searches
found the helper's compilation/call references, but no proof of its actual LSDA
and the pending ownership transition supplied here. No prior files are edited.

## Observed destructor semantics

The header at entry rdi is capacity at +0, allocation pointer at +8, initialized
length at +16. Rows occupy 40 bytes; the reference-counted pointer is at row +32.
The complete FDE decodes into 81 instructions; no guessed end or padding is used.

For row index i in a vector of length n, the normal loop holds
`r12=32+40*i`, `r13=1-n+i`, `r15=-72-40*i`. It atomically decrements the count
through the row pointer. A nonzero result advances without calling the release
helper. Zero calls rbp at `0x57d839f` with the address of that row's pointer.
The loop visits exactly the initialized rows; n=0 bypasses it. A nonzero capacity
then tail-transfers to the storage release slot with allocation pointer in rdi,
`capacity*40` in rsi, and edx=0. Zero capacity returns without that transfer.
No interpretation of edx as Rust alignment is assumed.

The 25-byte LSDA at `0x3ce600` has exactly three rows:

| Protected interval | Landing pad | Action |
| --- | --- | --- |
| 0x57d839f..0x57d83a1 | 0x57d83db | cleanup 0 |
| 0x57d83a1..0x57d8433 | none | 0 |
| 0x57d8433..0x57d8438 | 0x57d843a | 1 |

The first pad saves the exception pointer. If `r13=0`, the throwing row was
last and no suffix remains. Otherwise, `r12=base-r15=base+32+40*(i+1)` and
`r13=-r13=n-i-1` start the suffix loop at the NEXT row. Each remaining row is
count-decremented once and conditionally released. The throwing row is never
revisited. After the suffix, nonzero capacity frees the storage, then the saved
exception is passed to `_Unwind_Resume`. The suffix release call at `0x57d8436`
has action 1; its landing pad calls the common secondary-exception destination.
The action bytes specify filter -1, next action 0, empty exception-spec list.
This does not reconstruct the personality or prove that release can throw.

The CFG checks every direct branch boundary and includes both authenticated
exception edges. Singleton rbp provenance at BOTH calls is the RIP-relative load
at `0x57d8371`, slot `0x64e4cb8`. ELF RELATIVE relocation binds it to
`0x5a8e7c0`, the payload helper characterized in the predecessor. Storage release
slot `0x64df4a0` binds to `0x635de30`; secondary-exception slot `0x64df4c0`
binds to `0x1680cab`. The PLT relocation independently authenticates
`0x63f0a50` as `_Unwind_Resume`.

## Pending element and insertion boundary

At `0x58249ba`, the just-decoded reference is staged at rsp+0x80. Initialized
length is loaded at `0x58249c2`; a full vector calls growth at `0x58249d4`
before insertion. Its LSDA routes to `0x5824b20`: decrement the pending
reference, conditionally release through `0x64e4cb8` with argument rsp+0x80,
then pass the vector header at rsp to `0x57d8340` at `0x5824b48`.

Insertion at `0x5824920` copies the pending pointer and 32-byte prefix into
row n. Only AFTER those stores do `0x5824950/0x5824953` increment and publish
length. Thus the pending row and initialized prefix are separate resources at
the growth call. The caller's secondary-exception route is already documented
in exception-edges; this packet adds the complete downstream vector destructor.

The growth slot `0x64e5028` binds to the full 100-byte FDE at `0x5962770`.
Its only explicit memory writes are capacity and allocation pointer stores
at `0x59627b9/0x59627b5`; neither touches length. Its allocation helper
`0x5963650` receives a temporary stack-result pointer, old capacity/allocation,
new capacity, 8 and 40. The vector-header pointer is not passed as an argument.
The error arm calls `0x64df498 -> 0x141e264` without publishing header writes.
Under valid nonaliasing Vec storage and the helper's argument-based ABI contract,
growth does not make the pending element part of the initialized prefix.
The allocation helper's internal behavior is not newly reconstructed here.

## Replay and controls

From repository root (Python, Capstone 5.0.7, pyelftools, hydrated target):

```sh
python3 -B research/work-items/RE-005-i3929-serialization-ownership-vector-drop/replay.py
sha256sum -c research/work-items/RE-005-i3929-serialization-ownership-vector-drop/MANIFEST.sha256
```

Default replay is deterministic and does not write tracked files. `--write`
regenerates observations.json and instructions.tsv. Actual FDE parsing uses
`tools/fde_extents.py`; the bounded LSDA encoding follows the predecessor's
MIT parser, rechecked against this different table. The raw export contains the
256-byte helper, 100-byte growth wrapper and selected caller instructions only.
observations.json retains FDE/file offsets, body hashes, complete CFG edges,
LSDA bytes, relocations, 29 arithmetic boundary cases and ten rejected controls.

Boundary cases include empty/one/two/seven rows, 0x6666/0x6667 rows, and the
largest 40-byte capacity below isize::MAX; selected throw indices are first,
middle and last, with equal/spare capacity where representable. These are
instruction-backed arithmetic checks, not captured-target execution. Corruptions
bypass image hashing: stride, Arc offset, suffix origin, call register, release
slot, reference-count branch, free-size scale, truncated body, truncated LSDA,
and redirecting the exception into the current row. All must fail the analysis.

`make doctor verify` passed before authorship; full verbose log is retained at
work/worker03-doctor-verify.log with digest/tail in offline.log. Focused replay
passed after generation and again without writes. No build jobs or captured code
ran. Full suite/catalogue remain assigned to the coordinator. No inventory or
literal interpretation changed, so make reproduce was not needed.

## Assumptions and remaining gaps

Assumptions: SysV callee-saved register preservation (including conforming unwind),
valid Vec length/capacity/nonaliasing storage, valid positive reference counts,
immutable loader-established slots, argument-based helper memory effects and
nonreturning unwind-resume/secondary-exception calls. Malformed pointers, hostile
interposition and arbitrary exception-context changes are not modeled.

No independently new Rust implementation, normalization masks, additional matched
bytes, helper-wide identity, runtime behavior or whole-ELF closure is claimed.
The complete selected helper's static ownership flow is covered; allocation
internals, release-helper exception feasibility and personality behavior remain
open. Next distinct question: establish the `0x5963650` allocation-result/error
contract and its memory effects without relying on the ABI memory assumption.
