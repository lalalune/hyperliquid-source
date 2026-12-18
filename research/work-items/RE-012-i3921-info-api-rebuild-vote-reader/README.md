# RE-012 #3921: validator vote-account response reader

Component: info-api. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference snapshot: `75ac873a2a21732445f18a81b10253ae1b1e398e`.
Independent MIT Rust and analysis. Static target inspection only; no gate request.

## New bounded recovery

`candidate.rs` recovers the complete reader's cursor construction, collector
handoff, sorting dispatch, returned ownership and cleanup seam. The native
reader is **0x2666fe0..0x2667135 (341 bytes)**. Previous query-map work identified
it, and vote-tree-next recorded its collector call, but neither reconstructed
this reader. An exact-start search of the main and sharded byte-window registries
found no comparison. Source, tests, packet README and manifest searches found
only those two prior mentions. No previous implementation or packet is changed.
All new source is packet-local and has no Cargo or repository source dependency;
no registered/pinned source file is modified.

This is a **helper-parameterized reconstruction**, with executable fixture
implementations of the collector, sorts and release. It is not a linked native
account response implementation. The newly measured candidate is 338 bytes;
the original is 341 bytes. The complete bodies are retained as hashes and the
compiler body as hex in `comparison.json`. No aligned-byte percentage, masks,
relocation placement, identity credit or added coverage is claimed.

## Observations and inference

`original.txt` contains the complete original instruction stream. Coordinates
are ELF VAs mapped through PT_LOAD segments. `observations.json` pins the
341-byte reader, 1,629-byte caller, 1,776-byte collector, 257-byte small sort and
92-byte cleanup helper. It retains exact focused FDE/CIE bytes, LSDA addresses,
two direct incoming call instructions, two dynamic relocations, selected query
mapping and the empty address-seed record. Replay verifies FDE start/length/CIE
links, full decoding and all direct branch destinations. FDEs plus complete CFG
inspection support this bounded body; they are not a whole-node function census.

Observed transformations:

- Snapshot words at +0x4bc8/+0x4bd0/+0x4bd8/+0x4be0 are selected. Exactly
  `0x8000000000000000` selects the tree form (native `neg` overflow). This is
  not a test of every value with the high bit set.
- The tree cursor is nine words: `[present,0,root,height,present,0,root,height,count]`.
  Null root forces count/presence to zero. The height word is still copied.
- Otherwise the words describe deque capacity, pointer, head and length.
  Empty length produces two empty spans at the pointer. Nonempty head is
  reduced by **one** capacity if head >= capacity; valid deque states require
  head < 2*capacity. The first and wrapped second spans use **304-byte** rows.
  The cursor is `[2,first_begin,first_end,base,second_end,0,first_end,base,tail_count]`.
  The candidate preserves observed wrapping arithmetic, not a generalized modulo
  operation or an added validation/error policy.
- The collector is called once at 0x26670c7 -> 0x2360db0. Its three result
  words occupy +8/+16/+24 on the stack. The middle word and last word become
  sort arguments. Inferred names are capacity, pointer and length; native
  type names and the collector's complete implementation remain outside scope.
- Length 0/1 skips sorting; 2..20 calls 0x26d1ec0; >=21 calls the slot
  0x64e5fc0. Its R_X86_64_RELATIVE destination is 0x4f3fc50. The large-sort
  third argument is a pointer to a pointer to a stack-local closure location.
  No closure payload byte is read by the reader. Candidate uses MaybeUninit
  rather than imposing an initialized payload.
- Normal return moves all three result words without releasing them. The
  landing block calls 0x26a8010, then `_Unwind_Resume`; cleanup failure calls
  slot 0x64df4c0 (R_X86_64_RELATIVE destination 0x1680cab).

The query-map's `validatorL1Votes`/variant 33 naming remains inherited attribution.
Both reader calls in its 0x2a59830 poll are freshly checked at 0x2a59932 and
0x2a59a4e. Reader access to the snapshot and actual calls are new direct evidence;
request decoding, locks and snapshot coherence are not newly established.

## Rust comparison and helper boundaries

Rust 1.95.0 (59807616e), edition 2024, opt-level 3, debuginfo 0, PIC default,
default unwind behavior, `--crate-type lib --emit=obj`; no Cargo dependencies.
All compiler commands are in replay. It reads actual ET_REL symbol extents,
bytes, relocation types, symbols, offsets and addends. Two fresh source paths
produce identical body/relocation records, independently of crate hashes.

The compiler emits GOTPCREL calls to the four named helper seams, PLT32 for
`_Unwind_Resume`, and GOTPCREL for `core::panicking::panic_in_cleanup`. Native
collector, small-sort and release calls are direct rel32; large-sort and
cleanup-panic calls are indirect. Register allocation and block ordering also
differ. The native helper addresses above are semantic bindings, **not** applied
relocations or proof that unresolved source symbols implement those helpers.
The candidate's `Rows::drop` supplies the cleanup call and unwind machinery.

An initial eager-value cursor prototype compiled to 331 bytes and was also
unmatched. Lazy snapshot field accesses and an uninitialized closure location
removed two unwarranted source assumptions; the retained candidate is still
unmatched at 338 bytes. No target instruction bytes were inserted into Rust
or compiler output. No target or compiler harness is executed; only independently
authored Rust test binaries execute.

## Replay and controls

From repository root, no arguments:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-rebuild-vote-reader/replay.py
(cd research/work-items/RE-012-i3921-info-api-rebuild-vote-reader && sha256sum -c MANIFEST.sha256)
```

Requires Python 3, Capstone, pyelftools, rustc 1.95.0 and the authenticated
artifact at its usual relative path. No machine-specific Cargo path, historical
Git object, shared generated file or mutable registry hash is required.
Replay reads only this packet and the target; fresh scratch directories are
created under `work/`. Builds are sequential (one job). There are three tests
per build, run in two distinct directories:

- All valid deque spans for capacities 1..32, heads in 0..2*capacity and lengths
  0..capacity; zero capacity/length, boundary head==capacity, exact first-span
  exhaustion, wrapping addresses, null/populated trees and high-bit controls.
- Counts 0, 1, 2, 20, 21, 22 and usize::MAX select the expected sort and preserve
  all returned words. No row memory or invented live state is dereferenced.
- Both sort paths unwinding release exactly once; collector unwind releases
  no unconstructed result; successful return releases only when the caller drops.

Ten compiled Rust mutants must fail these tests: sentinel, tree count, row
stride, head boundary, span split, both sort cutoffs, release omission and cursor
tag. Ten native operand/branch/call mutations must fail semantic anchors before
body hashing. Four shifted/truncated/padded extents must fail decoding/anchors.
Replays also passed in **two isolated absolute roots**, each containing only
this packet and a copy of the target; Python verified exact body AND relocation
record equality. `validation.txt` records actual outcomes.

## Limitations and next step

All positive tests use helper doubles; they do not validate collection contents,
row comparator semantics, allocator identity or native helper behavior. The
reader recovery assumes valid stable snapshot state and normally valid helper
results. Tests of corrupt/shifted evidence are rejection controls, not a new
native malformed-input policy. Double-unwind abort behavior is compiler-provided
and not executed by this packet. LSDA bytes, protected callsite ranges, CFI
program identity, transitive helper code, original native Rust ABI/types and
integration remain unproved. In particular, landing-block observation is not
full exception-table equivalence. Full info-api and ELF identity remain open.

Next bounded work: recover the collector's 224-byte output row construction and
link the established iterator and sorting helpers, then compare this reader
using concrete recovered types and native helper visibility. No shared source,
registry, generated file or acceptance gate changes here.
