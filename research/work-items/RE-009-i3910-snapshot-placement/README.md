# RE-009 #3910 · Snapshot row cleanup, map iterators and exception dispatch

Can an independent Rust model of the two snapshot row layouts predict all transfers
in the registered copies, including which helpers run during cleanup? Both
info-api snapshot entry points have static call paths to all 19 Storage leads.
The main comparison uses two explicit layout hypotheses in scratch copies.
Neither production file changes.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `b2b3c16216364e1ee9e94faa747090795201b5b4`.
The [owner inventory](../RE-009-i3910-storage-inventory-owners/inventory.tsv)
lists all 19 primary PCs as Storage leads based on registered claims.

## Evidence

Change types: non-ui

Proof of change: [Two key-builder drops](../RE-009-i3910-storage-key-builders-wave1/)
used an opaque 72-byte value and an unrelated element type. The
[selector probe](../RE-009-i3910-storage-snapshot-drops-wave2/) and
[exact copies](../RE-001-node115-exact-copy-registration/) established instruction
shapes. [Pair B](../RE-009-node115-i3910-pair-b/) checked exception metadata
at five observed layouts. Here [rows.rs](rows.rs) uses the underlying
[Storage record](../../../src/node115-db/src/snapshot.rs) in
[info-api’s row types](../../../src/info-api/src/save_l4_snapshots.rs)
for normal and exceptional cleanup. A replay withholding all
19 primary bodies still chooses exactly the same bindings. The comparison then
checks every byte, including each operand.

| Measured scope | FDEs | Raw equal | Compiler fields | Equal after placement | FDE bytes | LSDA bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Registered Storage leads | 19 | 11,495 | 377 | 12,857 / 12,857 | 1,800 | 1,348 |
| Callee comparisons | 20 | 4,359 | 123 | 4,809 / 4,809 | 1,656 | 496 |
| Combined | 39 | 15,854 | 500 | 17,666 / 17,666 | 3,456 | 1,844 |

No residual masks. Two shared CIEs add 56 compared frame bytes. No new windows,
denominator change, reattribution or gate request. The callee row includes sixteen
[vector drops](../RE-009-i3910-a-snapshot-vectors/), a distinct
[runtime record](../RE-012-node115-runtime-high-writer-cleanup/), two
[guards](../RE-002-node115-json-map-value-guards-link/) and the
[iterator traversal](../RE-002-node115-wave20-mono-link/).

Test results: Two serial builds of the supplied model agreed on 12 x86-64
ET_REL objects. Recording and clean replay both passed. The offline comparison
used a read-only `7f21f18d2f99514a8d8d5c84635931ecb883bada` input tree with the
Pair B verifier supplied from the reference checkout. All declared source hashes
and linked witness slices agree with the reference. A registry check against
`60ec7a248f7f44130c846f712942d8bd621179e3` found all 39 intervals with
the same target hashes. Repository checks and the
integrated revision belong to the coordinator.

Runtime logs: [offline.log](offline.log) contains the target digest, replay
command, versions and per-body output on Linux. [records.json](records.json)
retains source and object digests, raw compiler bytes, RELA records, placed bytes,
81 outside transfers, source locations, unwind records and controls. The
[placed text](placed.bin) concatenates compiler outputs in ascending VA
order after prediction. Each entry in `bodies` records integer `start`, exclusive
`end`, `source_offset`, `size`, `source_body_sha256`, role and individual
edges. The `projections` map preserves the raw objects’ symbol, code, fields
and exception table. The script freezes the predicted code before comparison.
No captured binary, rebuilt probe or chain input was executed.

## Caller and layout evidence

Both 521-byte wrappers, `0x273bb10` and `0x273bd20`, load the two location
records at `0x642cd18` and `0x642cd30`. Each record has a RELATIVE relocation
to `info_server/src/save_l4_snapshots.rs` at `0x4318ae`, length 36, line 51,
columns 45 and 80. At +0x7f and +0x140 each wrapper calls one wide and one
narrow [order producer](../RE-015-node115-info-api-identity-batch-2/).
The replay searches the 81 checked outside transfers separately for each wrapper.
`bindings.incoming_paths` lists the instruction VAs along all 38 routes. None
uses a primary function as an intermediate hop. For example both wrappers reach
`0x2774b90` through distinct wide producers and then `0x2dc2a60`, `0x23b5020`,
`0x1d1c330` and `0x2824ee0`. This establishes an info-api consumer and
explains the shared shapes. It cannot exclude other callers or prove any route
was taken at runtime.

The probe instantiates the recursive 168-byte record and a 176-byte wrapper
with an opaque trailing word. The optional user prefix is three opaque words.
For the two resulting `OrderRow` layouts, a 64-bit tag places the inner record
at +32 or +8. All four trials use the same Rust inputs except for two independent
changes to a temporary copy of `save_l4_snapshots.rs`. The production
`L4SnapshotOptions` declaration is extracted unchanged from `response.rs`.

| Probe configuration | Vector code sizes, narrow / wide | Book code sizes, narrow / wide | Result |
| --- | --- | --- | --- |
| Original order and inferred Rust layout | 244 / 243 | 989 / 972 | Wrong extents |
| `BookRows::Levels` declared first | 244 / 243 | 989 / 972 | Wrong extents |
| Only `#[repr(u64)]` on `OrderRow` | 202 / 202 | 952 / 952 | 22 fixed byte differences per book |
| Explicit tag and `Levels` first | 202 / 202 | 952 / 952 | All instructions and placements agree |

The first trial uses a signed-minimum niche in a payload field instead of
the observed leading zero test. The explicit tag alone corrects the two
vector bodies. Reversing the book variants also restores register allocation
in the 952-byte pair. These are conditional compiler findings for the tested
types and profiles. Original source declaration order remains unknown.
`controls.layouts` contains the three rejected builds’ raw code and offsets
for the equal-length controls.

## Observations

All PCs, slots and section positions are ELF virtual addresses. Extents are
half-open. The script validates the actual FDE ranges, the unwind index and
complete Rust function sections. The outer and vector columns show the
same-stride links. Each entry lists 208 bytes first and 200 bytes second.

| Outer pair | Bytes each | Vector pair, 202 bytes each | Recursive record, 297 bytes |
| --- | ---: | --- | --- |
| 0x1c539b0, 0x1c53d70 | 952 | 0x1c546d0, 0x1c54880 | 0x230af10 |
| 0x22f9a90, 0x22fa360 | 187 | 0x22fd4f0, 0x22fd800 | 0x230af10 |
| 0x2428410, 0x2428930 | 952 | 0x242a5b0, 0x242a760 | 0x230af10 |
| 0x24a9b70, 0x24aa210 | 952 | 0x24ab0b0, 0x24ab350 | 0x230af10 |
| 0x26a7c50, 0x26a8140 | 952 | 0x26a9f30, 0x26aa2c0 | 0x230af10 |
| 0x2774b90, 0x2775200 | 952 | 0x2776a70, 0x2776d40 | 0x230af10 |
| 0x2dd7600, 0x2dd80f0 | 952 | 0x2ddb3a0, 0x2ddb800 | 0x230af10 |
| 0x5b0a170, 0x5b0a760 | 187 | 0x5b0d3b0, 0x5b0db60 | 0x5b1e430 |

At `0x1c539c7` a negation followed by `jno` distinguishes the signed-minimum
sentinel. At `0x1c539f8` the cursor advances by 0xd0. The tag at the entry
start chooses the nested record at +8 or +32 before `0x1c539ff` calls
`0x230af10`. The 200-byte version advances by 0xc8. The small copies delegate
to the vector helper six times across normal and exceptional paths. At the
high addresses that helper calls `0x5b1e430`, also reached by the runtime writers.

The linked map iterators at `0x2480b30` and `0x24832e0` call `0x2442070` at
+0x18 and +0x8c. Each loads the allocator slot into R15, calls R15 at +0x68
and calls its 952-byte value destructor at +0x81. The protected range
[+0x6b, +0x86) lands at +0xa9. The subsequent call at +0xaf invokes
`0x2435200` or `0x2435320`. These 171-byte guards traverse the same iterator
and destroy the same typed values. Their original JSON probe labels only
constrain the layout. The 194-byte `IntoIter::drop` projection and the
inlined `drop_in_place` projection have identical unlinked text. The latter
starts protection at +0x81 and emits 40 LSDA bytes. Both target tables are
36 bytes and agree with the separate method.

## Placement hypotheses and checks

1. At `0x22b6490`, `0x22b6cd0`, `0x22b7510` and `0x22b7d50`, the two
   pairs of L4 producers link the insertion, short drop, record, map iterator
   and vector roles. For example, the five calls from `0x22b6490` reach
   `0x2dc2a60`, `0x22f9a90`, `0x230af10`, `0x2480b30` and `0x22fd4f0`.
   The insertion at `0x2dc2a60` calls that same iterator at +0x131 and
   the 952-byte drops at +0x728 and +0x73d. The second stride has the
   corresponding links from `0x2dc31b0`.
2. The collectors at `0x23b5020` and `0x239f4d0` link each low short drop
   to its high copy through separate cleanup and sort paths. For example,
   `ff 15 ae 06 13 04` at `0x23b5194` calls through `0x64e5848`. Its ELF
   RELATIVE entry resolves to `0x4f36cd0`, which reaches `0x4f2fc90`.
   Direct and bucket cleanup then converge at `0x5b0a170`.
3. Only the non-operand instructions in complete 202-byte and 171-byte
   helper candidates are used for shape selection. The model finds eight
   vectors per stride and five possible guards. The producer paths assign
   each outer stride, including the extra calls from vacant entry, bulk
   insertion and cleanup code. Six bucket tail calls corroborate destinations.
   Choose the nearest same-stride vector, the nearer of the two witnessed
   records and the two nearest guards in iterator order. The replay checks
   one-to-one assignment. Each predicted guard also has a unique complete
   placed match among all five shape candidates. These locality assumptions
   concern this specific link.
4. The compiler symbols, including their Rust disambiguators before ThinLTO
   promotion suffixes, agree between selected caller and callee projections.
   For each field, evaluate symbol or GOT address plus addend minus field
   address. Resolve the deallocator, panic, unwrap and personality through
   disjoint linked witnesses and unique dynamic slots. Resolve
   `_Unwind_Resume` through the named JUMP_SLOT and matching PLT stub.
   Three separate calls to `0x2442070` establish the traversal address.
   The LEAs in `0x2441210`, `0x2445ab0` and `0x244fcf0` agree on
   `0x642fba8` and `0x642fc20`. Check the two compiler-generated 24-byte
   descriptors, dynamic pointers and shared 95-byte `navigate.rs` path,
   including line/column pairs (600, 48) and (198, 39).
5. Use the separate unwind header for FDE positions. Predict each LSDA
   position by subtracting full compiler table lengths backwards from the
   next outside table. Check both CIEs, FDE backlinks, PC32 fields and all
   untrimmed CFI bytes. The 37 tables have 251 rows. `sites` records
   start, exclusive end, pad and action offsets. For a call, look up the
   return PC minus one. `edges` records field offset, role, destination,
   transfer offset, instruction and zero-based row, or null if uncovered.

## Reproduce and limitations

From the repository root with Rust 1.95.0, LLVM 22.1.2, GNU binutils 2.42
and Python 3.12.3 on Linux x86-64, run

```sh
p=research/work-items/RE-009-i3910-snapshot-placement
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--record` created the checked-in JSON. The builder copies the production
record source unchanged into a temporary directory under ignored `work/`.
It uses the Wave 2 allocator ABI shim, edition 2024, optimization level 3,
checked overflow, ThinLTO and two or sixteen codegen units. The insert
instantiations keep both value types in the map codegen context. No Cargo
graph or external crates are needed. The two-unit build supplies the short
rows and `dying_next`. The sixteen-unit traversal has 770 differences
outside its own fields. The sixteen-unit build supplies the remaining
projections. Earlier exploration without insertion retained a 1,004-byte
`Dropper` wrapper with a different symbol. The final map and guard both
reference the same 952-byte row drop directly.

Controls include one low-bit flip per compared byte, truncated text,
destination shifts, wrong sibling roles, a corrupted outside transfer,
a damaged location descriptor and changed source paths for both the L4
wrappers and the iterator. Mask-only
comparisons tolerate all 500 one-field mutations. The placed comparisons
reject them. A second prediction rejects any primary read and corrupts
all relocation bytes of the helper candidates before screening them.

The evidence supports shared cleanup code used from info-api and foundation
callers. It leaves exclusive `db/*` ownership, original application type
names, serialization, allocator implementation equivalence and whole-ELF
identity open. The model composes two compilation contexts. The next
question is whether any database checkpoint consumer outside the L4
save paths uses these same projections.
