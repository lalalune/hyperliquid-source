# RE-008 / #3926: bind the QC build to its actual tree iterator

Component: consensus. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; no captured execution, signature operations or networking.
Base: `c9e14f5320c8c70d6217a61c21cb32e0941481f3`.
The single authorized fetch succeeded: inspected origin/main
`a3b36188d87ce1d2586de20425b261b58850664f`; its changes from `8409173c6`
do not modify the reused packets or parsers. No merge or rebase was performed.
All authored files are in this new directory. No gate request or registry edits.

## Question and prior work

Batch 14 explicitly leaves `0x513b200` bound by role/address because its
`next_large` does not match. The key-projectors packet proves shared QC/tracker
call bindings but leaves the helper body outside that proof. RE-017's
nested-tree-key-projection and nested-tree-iterator-ascent packets establish
selected traversal instructions. Those semantics are prior findings.

The catalogue already registers `node115-rsc-513b200`, a 538-byte rust-alloc
match using a layout-equivalent representative. **These are not 538 newly
recovered bytes.** The additional result here is a concrete producer/consumer
binding: the existing QC Rust build itself emits that exact standard-library
specialization, its local wrapper points to it, both panic records match, and
its direct callers can be checked without treating the wrapper as the body.
The empty digest-bound seed catalogue supplies no inferred boundaries.

## Original observations and result

The whole target FDE is `0x513b200..0x513b41a`, exclusive end, ELF link-time
virtual addresses. It decodes completely into 127 instructions, with 23 local
branch edges whose destinations are instruction boundaries. Original FDE,
CIE and LSDA coordinates, file offset and hashes are in observations.json.

Two fresh, unmodified builds of batch 14's MIT reconstruction produce:

* A **five-byte** `next_large` tail-jump wrapper. Its real ELF PLT32 relocation
  names the concrete `BTreeMap::Iter::next` specialization emitted in another
  codegen unit. source-callers.json checks six real compiler relocations from
  the collector, projector and verifier to that same wrapper symbol. It is not compared as a 538-byte implementation.
* The actual **538-byte** std iterator. It matches **522/538 raw bytes** and
  **522/522 bytes outside four genuine ELF relocation fields**. Resolving every
  field with `S + A - P` predicts **538/538 target bytes**. No bytes are patched
  into source or used as an implementation; rebuilt.hex is unlinked compiler
  output, retained only as comparison evidence.

| Source relocation offset | Type | Bound target |
| --- | --- | --- |
| +0x1ff | R_X86_64_PC32 | Location `0x64a3718` |
| +0x205 | R_X86_64_GOTPCREL | slot `0x64df830` |
| +0x20e | R_X86_64_PC32 | Location `0x64a2068` |
| +0x214 | R_X86_64_GOTPCREL | slot `0x64df830` |

Both call symbols are the compiler's `core::option::unwrap_failed`. The slot
has one symbol-free RELATIVE relocation to FDE start `0x1680c10`. Its body
is not reconstructed here. Both complete 24-byte Location records have zero
on-disk pointer fields and RELATIVE pointers to `0x43a956`. The 95 filename
bytes match the compiler's
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs`.
Line/column pairs are **534:47** and **161:36**. Filename relocation, length,
line and column are checked separately from code relocation normalization.
These data also occur in prior signing-bindings work; their new role here is
closing the concrete iterator object's relocation graph.

The complete .text E8 candidate scan finds **19 validated direct calls in 15
FDE owners**, zero rejected candidates and no RELATIVE pointer to the helper
entry. Each accepted site is decoded from its owner's FDE start. Notably:

* QC collector `0x4e00160`: `0x4e00305`, `0x4e004d3`, `0x4e0054e`.
* QC verifier `0x595f880`: `0x595fb68`.
* QC projector `0x5acc370`: `0x5acc3cf`, `0x5acc593`.
* Tracker projector `0x5b7b900`: `0x5b7b95f`, `0x5b7bb23`.

The remaining owners are retained by address, without invented semantic names.
This confirms shared helper ownership rather than QC exclusivity. In combination
with the prior call-site evidence, its descriptor is passed by mutable reference
and it returns key/value pointers; a null key denotes exhausted iteration.
Traversal/layout semantics remain those established by the earlier packets.

## Reproduce and controls

From repository root, with the authenticated target and installed rustc 1.95.0
(59807616e, 2026-04-14), Python 3.12.3 and Capstone 5.0.7:

```sh
P=research/work-items/RE-008-i3926-consensus-ownership-tree-next-binding
PYTHONDONTWRITEBYTECODE=1 python3 "$P/check.py"
PYTHONDONTWRITEBYTECODE=1 python3 -O "$P/check.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The checker reuses the source and ELF reader from batch 14/signing-bindings and
the FDE/xref parser from the preceding key-projectors packet, with no changes to
those files. Source and object hashes, full commands and original output are
retained. Builds run serially in ignored work/; no target image is executed.
`--record` creates missing snapshots only and always compares existing ones.

Positive controls: two fresh byte-identical builds, all four relocation
predictions, both complete Location records, and known QC/tracker call sites.
Negative controls below the target digest check: 538 single-bit target-byte
mutations (including masked operands), four explicit relocation-field flips,
two Location-line flips and one truncated source extent. Exact equality rejects
all mutations. These are comparator controls, not malformed-tree runtime tests.
A separately authored minimal `iterator.rs` instantiation is a natural boundary
control: it emits **522 bytes**, not 538. Identical public iterator types and
value size alone do not prove whole-body identity across build contexts.

## Limitations and next step

The collector remains unmatched: the unchanged batch-14 candidate is 1,307
bytes against 1,328. Exploratory borrowed-key/copy variants also failed to close
it; no collector replacement or guessed source semantics are submitted.
The new result closes the concrete QC build's tree-step body and its four static
bindings, not the collector or whole consensus component.

This reuses licensed Rust std and the repository's independently authored MIT
source. It does not identify original private type names. Non-RELATIVE data
pointers, computed/indirect callers, callee body behavior, CFI/LSDA equivalence,
linker placement and runtime loader behavior remain unmeasured. Full target
hashing does not convert a narrow code comparison into whole-node identity.
Next: resolve the collector's separate key-copy/membership codegen difference
while preserving its ring/tree branches and exact error payload provenance.
