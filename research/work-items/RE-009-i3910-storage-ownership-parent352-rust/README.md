# RE-009 #3910: complete parent-352 cleanup Rust candidate

Component: storage/snapshot callers of shared error cleanup; exclusive storage
ownership is not established. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
New Rust is independently authored MIT from observed machine contracts. Static
target inspection only; the only executed programs are authored fixture tests.

## New increment and overlap

The immutable `RE-009-i3910-storage-ownership-nested352` packet already maps
this parent and its child, but leaves their Rust reconstruction unmeasured.
This packet implements the entire parent at `0x230d060`, retaining its child as
an explicit external boundary. It adds actual compiled comparisons and tests;
it does not claim the preexisting dispatch observations as new discoveries.
Searches of `src/`, byte-window registry and ownership packets found no parent
implementation. The prior worker's `2be238285e93840f7e0bd17d131b78b2e61977cd`
implements a different child (`0x2311590`). That packet is absent from this
coordinator snapshot, but the saved commit remains intact. No old files were
restored, modified or deleted. Seed candidates are empty and digest-bound;
no catalogue counts or literal leads supply bounds here.

## Evidence and contract

Coordinates are original ELF virtual addresses. Actual FDE is
`[0x230d060,0x230d1db)`, 379 bytes, SHA-256
`0921e96596529f3d71f9a5b907b081d4464922a22beb9859d19512e5ad53911d`.
`target.tsv` retains this complete bounded body. Every replay authenticates the
whole ELF and invokes the predecessor's FDE/CFG/LSDA/table/xref checker, then
compares its records and disassembly exactly against the original files.
GNU objdump and Capstone independently agree on instruction starts.

The incoming outer-helper tail at `0x23082b0` adjusts its argument by 16
at `0x23082a5`. The parent's 36-entry signed-relative table is at `0x5ea3f0`.
Let P be the parent's input pointer:

| Byte at P | Implemented observed action |
| --- | --- |
| 3 | Qword q at P+16: q<38 or q=49 delegates with P+16; q=38..48 or 50 returns; q>50 uses dynamic payload P+24, metadata P+32. |
| 15 | Delegate with P+16. |
| 21,27,29,30 | Release pointer P+16 iff size P+8 is nonzero. |
| 31 | Release pointer P+24 iff size P+16 is nonzero. |
| 34 | Release pointer P+56 iff signed size P+48 is positive; then independently release P+32 iff selector P+24 is neither 0 nor 2 and size P+40 is nonzero. |
| Other 0..35 | Return without selected payload cleanup. |
| 36..255 | Dynamic payload P+8, metadata P+16. |

Direct delegation tails `0x230d0ab` and `0x230d19f` reach `0x2311590`.
The Rust `nested_cleanup` declaration preserves that unresolved dependency;
the test definition only records arguments and can unwind. It is not a
reconstruction of the child or proof of production callback behavior.

Dynamic paths cache payload and metadata before the optional metadata[0]
callback. Afterwards metadata[1] is the release size, with zero skipping release;
metadata[2] is alignment. Flags are zero if alignment <= size and <=16,
otherwise trailing-zero count of alignment. The RAII guard also implements
this post-callback read on unwind. Original LSDA at `0x20e060` protects calls
`0x230d0ea` and `0x230d162`, landing at `0x230d1a4`/`0x230d1a6` respectively.
Both perform the conditional release before resume at `0x230d1d6` to
`0x63f0a50`. Four parent release sites resolve to slot `0x64df4a0`, whose
RELATIVE relocation addend is `0x635de30`. No allocator/unwinder closure is
claimed. Concrete enum and metadata identities remain inferred/unknown.

## Reproduce and comparisons

From repository root, with no arguments:

```sh
python3 -B research/work-items/RE-009-i3910-storage-ownership-parent352-rust/replay.py
(cd research/work-items/RE-009-i3910-storage-ownership-parent352-rust && sha256sum -c MANIFEST.sha256)
```

Replay resolves paths from its own location and works from `work/` too.
Requires Linux x86-64, rustc 1.95.0, Python, Capstone, pyelftools and GNU objdump.
Exact tool versions/outputs are in `offline.log`; exact compiler flags in
`replay.py`. No Cargo/dependency downloads. Builds run serially (one job).
Only ignored disposable `work/` paths are written by normal replay. Optional
`--record` regenerates this packet's measured output during development.

Two fresh absolute source paths yield identical complete objects. At both
optimization levels 0 and 3, both paths pass five tests each: all 256 byte tags
with nonzero upper bytes, 69 nested-selector boundary words and one delegated
unwind, 45 single-buffer size cases, 405 ordered dual-buffer cases, 5,184 dynamic
cases (3 routes x 9 sizes x 64 alignments x 3 callback modes), and six callback
metadata-mutation cases including unwind. All release effects are recorded,
not actual allocation/deallocation. Fixtures are synthetic, with valid pointers
where read; huge sizes/alignments test arithmetic only.

Seven separately compiled mutants fail with exit 101: qword instead of byte tag,
unsigned first size, incorrect second selector exclusion, wrong child pointer
offset, omitted q=49 delegation, wrong flags predicate, omitted unwind release.
The inherited checker additionally exercises 256 byte tags, 68 niche boundaries,
832 layout pairs and 85 rejected table/LSDA corruptions. These controls are not
execution of the captured node, nor differential target behavior tests.

`comparison.json` retains all complete code-section hashes and all object
relocations (including jump table and unwind references). `source-disassembly.txt`
is actual compiler output. Target: **379 bytes**; candidate entry: **321 bytes**
plus **48-byte** cleanup helper. **raw_equal=false**. No normalization, truncation,
padding or transplanted bytes. Complete object equality across two builds is
reproducibility, not target identity; helper, data and relocation closure remain
open. No byte registry, gates or generated files change.

## Validation and remaining gaps

`make doctor` passed. `make verify` failed on an existing packet digest mismatch
for `src/clearinghouse/src/margin_tiers.rs`; raw failure is in `validation.txt`.
This unrelated file was not changed or bypassed. Focused replay and manifest
checks pass; full suite/catalogue remain assigned to coordinator. No inventory
or literal interpretation is changed, so `make reproduce` is not applicable.
An initial fixture expected flags zero for size 7/alignment 8; the recorded
predicate requires 3. That expectation was corrected before passing replay;
the implementation was unchanged. The initial failure remains recorded.

Preconditions: selected fields readable/aligned; live metadata/payload and
callable function pointers; nonzero power-of-two alignment; release cannot
unwind. Rust callback ABI is a supported local assumption, not recovered type
identity. No claim of valid production objects for all raw selector values,
snapshot construction reachability, integrated reconstruction, complete helper
closure, or whole-node identity. Next: bind concrete constructors and callback
metadata reaching this parent and resolve its unequal compilation/unwind layout.
