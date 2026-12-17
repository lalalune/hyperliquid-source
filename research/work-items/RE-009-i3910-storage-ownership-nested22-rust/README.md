# RE-009 #3910: nested selector cleanup Rust candidate

Component: storage/snapshot callers of shared cleanup, not exclusive storage
ownership. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference/base: `b2ebe0cd1`. New Rust is independently authored MIT from observed
machine contracts. No inferred/unlicensed source or target bytes are implanted.
Static target inspection only; executed programs are synthetic Rust tests.

## Missing implementation and overlap

The nested352 packet established the complete FDE at `0x2311590` and its two
incoming tails but explicitly left Rust reconstruction unmeasured. This packet
supplies that missing complete cleanup candidate, source-level unwind tests,
and a complete-extent comparison. Earlier worker commit `539d7ed74` implements
the different tagged-word child at `0x2308f50`; it is not repeated here.
Fetched main, recent worker branches, current `src/`, byte-window registry,
selector-drop, nested352, box194-unwind and tagged-drop-rust were reviewed.
Only the nested352 evidence and broad address ledgers referenced this entry;
no implemented/registered body was found. Digest-bound seed candidates are
empty. No literal or inventory inference supplies function bounds.

## Observations and reconstructed contract

All addresses are original ELF VAs. Actual FDE is `[0x2311590,0x2311670)`:
224 bytes, body SHA-256
`4bfe594a5fd7b2fa7d5e5abd9adbb70c206079b6d9d1fa7d0c121a98a34b53fe`.
`target.tsv` retains its full bounded disassembly and original bytes. Replay
reparses the actual FDE/LSDA records and ELF relocation, and verifies the entire
immutable predecessor records/disassembly, including GNU objdump agreement
with Capstone instruction starts. No masks or operand normalization.

Let H be the input pointer. The qword tag at H selects:

| Tag | Observed effect implemented |
| --- | --- |
| 0–36 excluding 22/23 | Return without payload read. The target uses mask `0x1fff3fffff`. |
| 22 | Null table pointer at H+8 returns. Otherwise load callback from table+32; call with RDI=H+32, RSI=*(H+16), RDX=*(H+24). No local release after return/unwind. |
| 23 | Release pointer H+16 with size H+8 and flags zero only when that size is **signed positive**. |
| >36 | Cache payload H+8 and metadata H+16. Invoke optional metadata[0] with payload; afterwards release payload if metadata[1] size is nonzero. Alignment is metadata[2]. |

Dynamic-release flags are zero when alignment <= size and <=16, otherwise
trailing-zero count of alignment. Metadata size/alignment are read after the
callback; a dedicated callback-mutation test preserves that ordering. Dynamic
callback unwind also performs the same conditional release, then propagates.
The Rust RAII guard independently implements this ownership requirement.

The dynamic callback at `0x231160a` is protected by LSDA cleanup range
`[0x2311607,0x231160c)`, landing at `0x231163b`, action zero. The landing
pad resumes via `0x63f0a50` at `0x231166b`; it never invokes the callback a
second time. Release sites `0x23115f1`, `0x2311635`, `0x2311662` resolve to
slot `0x64df4a0`, RELATIVE addend `0x635de30`. Allocator/unwinder code is not
reconstructed. The three-argument callback at `0x23115db` is a tail jump;
its concrete callback identity remains unknown.

The predecessor rechecks tails `0x230d0ab` and `0x230d19f` to this entry,
within parent FDE `[0x230d060,0x230d1db)`, and the outer tag-352 edge from
`0x2308120`. Snapshot selector calls into that outer cleanup family are prior
context, not proof that a valid snapshot parse produces tag 352 or nested 22.
Type/table/cleanup names are inferences. Exact instructions and layouts are
observations; domain type identity and production reachability are unresolved.

## Replay and controls

From repository root, no arguments:

```sh
python3 -B research/work-items/RE-009-i3910-storage-ownership-nested22-rust/replay.py
```

The script resolves paths from its own location and works from any directory.
It writes only disposable ignored `work/` build directories. Optional developer
`--record` refreshes only this new packet's comparison and disassembly outputs.
Requires Python, Capstone, pyelftools, GNU objdump and pinned rustc 1.95.0;
versions and original outputs are retained in `offline.log`/`validation.txt`.
No Cargo dependencies/downloads or target execution. Builds run serially.

Two fresh source paths produce byte-identical complete objects. Each runs six
tests at opt levels 0 and 3 with panic=unwind: 6,336 dynamic cases per run
(3 tags, 11 sizes, 64 power-of-two alignments, 3 callback modes), all 35
inactive tags, null callback-table handling, six three-argument callback
return/unwind fixtures, six signed-size boundaries, layout offsets and a
metadata-mutating callback. The recording release stub checks arguments and
ordering without deallocating synthetic fixtures. High sizes/alignments test
arithmetic, not allocation feasibility. Arbitrary dynamic words are not pointers.

Five separately compiled mutants must fail with exit 101: unsigned size check,
swapped callback arguments, incorrect flags predicate, omitted unwind release,
and treating dynamic boundary 37 as inactive. Mutations use valid fixtures and
do not intentionally dereference invalid pointers. Inherited static controls
include 85 rejected table/LSDA corruptions, 256 byte tags, 68 niche boundaries
and 832 layout arithmetic pairs. These are bounded checks, not target execution.

## Comparison and limitations

`comparison.json` retains whole target/source body hashes, all source text
extents, object digest and unresolved linker relocations. `source-disassembly.txt`
retains the actual compiled output. Result: **raw_equal=false**. Source entry
is 199 bytes with a separate 48-byte release helper; the target is a single
224-byte FDE. No truncation, padding, transplant, normalization, registry update
or identity credit. Original compiler decisions, exception metadata layout and
helper closure remain unproved; deterministic local objects are not equivalence.

Preconditions: readable aligned selected layout, live valid payload/metadata,
nonzero power-of-two alignment, callable function pointers, and non-unwinding
release. Callback Rust ABI is an assumption supported by observed arguments and
local unwind behavior; this does not identify the original Rust type. No full
snapshot/ownership-graph/node claim and no gate change. Next: bind a concrete
producer and callback table for tag 22, or close compiler/code-generation and
helper relocation differences for this complete candidate.
