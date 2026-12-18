# RE-009 #3923: mixed-history split reconstruction and register-liveness proof

- Component: abci; source base `163d0cbc1` (earlier wrapper increment preserved).
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: complete FDE `0x4de4a60..0x4de509a`, 1,594 bytes, ELF virtual addresses.
  FDE/LSDA coordinates and file offset are recorded in comparison.json.
- Result: independently authored Rust, complete raw comparison, all 19 operand
  bindings, and a bounded register-renaming/liveness check of the normal CFG.
  **Raw and relocation-only identity both remain false. No gate change or new
  byte-credit registration is requested.**

## Missing proof and overlap

The preceding retention-wrapper packet left its split call unclosed. The older
abci-history-split-off packet covers `0x4de5ad0`, but explicitly excludes this
inlined-search copy; it mentions an unretained near candidate without proving its
instruction differences. This packet supplies a reproducible complete candidate,
proves the scope of its register differences, and binds its dependencies and data.
It does not rediscover the retention policy or claim another exact split match.

The refreshed main revision and shard-expanded registry overlap scan are in
`overlap.json`. The selected FDE has no registered overlap. Already registered
callee comparisons receive no new credit. The catalogue's seed-candidates file
has the target digest and no inferred address seeds. FDE records and direct calls
supply boundaries and attribution instead: mixed retention at `0x5a04d9a` and
apply-block at `0x5a0584e` both call this function. These are checked instructions,
not comment-derived boundaries; this is not an exhaustive xref census.

## Observations and independent source

The native function dispatches on the small-ring/tree representation. The ring
path searches its two physical slices, splits at the first key **not less than**
the unsigned cutoff, and keeps equality in the returned half. The tree path
splits and counts through separate helpers. It then demotes each tree half whose
length is below 32, in retained-half then returned-half order. Tests exercise both
representation changes, including 31 versus 32 rows and `u64::MAX`.

`split.rs` reuses the repository's MIT map/demotion skeleton and allocator adapter
from RE-009-node115-abci-history-split-off. The new independently written generic
two-slice partition preserves the established branch relation while making its
search available for inlining. The offset addition wraps in source, but cannot
wrap for a valid VecDeque: both slices partition one allocation and the returned
index is at most its length. Invalid fabricated container headers are outside the
Rust validity premise. No inferred proprietary source or target code is linked.

## Complete comparison and limits of normalization

Two fresh serial rustc 1.95.0 builds (LLVM 22.1.2, opt-level 3, overflow checks,
eight codegen units, ThinLTO) produce identical bodies and relocation records.
The candidate is 1,594 bytes, with 1,506 raw-equal bytes. The 19 genuine compiler
RELA fields occupy 76 bytes. Of the other 1,518 bytes, 1,501 agree; the remaining
17 are explicitly listed. Compiler output in `compiler.bin` is untouched.
No native-displacement placement or byte patching is performed.

A separate check decodes all 356 instructions and compares complete instruction
forms after exchanging RSI/RDI (and ESI/EDI) only in three explicit regions.
It also permits the two independent zero writes at offsets `0x1cc/0x1ce` in the
opposite order. Both leave identical relevant flags; the following path overwrites
flags before their next use. All other instruction bytes, internal destinations,
stack offsets, immediates and operands remain fixed. This is **not** a relocation
mask extension or a raw-equal result.

Normal-CFG liveness is calculated independently for both bodies. The two region
entries and three exits have neither exchanged register live across the boundary;
internal branches remain inside the renamed region set. There are no calls inside
those regions. Self-XOR is treated as a zero definition; calls conservatively read
both SysV argument registers before clobbering them. The liveness check initially
failed when self-XOR was incorrectly treated as reading the old value; the checker
was corrected rather than excluding that boundary. This is a bounded structural
proof under valid container and helper-contract assumptions, not target execution,
a proof of memory safety, or verification of exception metadata.

## Relocations, constants and remaining dependencies

Every source RELA field is matched to an original instruction's effective operand.
The replay checks allocator/panic GOT pointees, memcpy and unwind import names, the
out-of-bounds text, and both full Rust panic Location records by content (path,
length, line and column). It follows the ThinLTO-promoted B-tree Location through
its defining sibling object. Compact original instructions are in `target.txt`.

The same build's split-length helper (313 bytes), collector (673 bytes), and map
drop (171 bytes) agree outside their own relocations. These are dependency checks,
not recursively bound linked matches. The node-split helper remains 2,923 compiled
versus 2,267 native bytes; owning iterator advance remains 958 versus 938. Those
negative results are retained. Allocator behavior, panic/unwind bodies, LSDA,
complete dependency closure, original source annotations and the whole ELF remain
unproved. Allocation failure and captured node/visor execution were not tested.

## Replay and controls

From repository root, with no arguments and no networking:

```sh
python3 -B research/work-items/RE-009-i3923-abci-rebuild-mixed-split/replay.py
python3 -B research/work-items/RE-009-i3923-abci-rebuild-mixed-split/check_overlap.py
(cd research/work-items/RE-009-i3923-abci-rebuild-mixed-split && sha256sum -c MANIFEST.sha256)
```

The default replay writes only ignored `work/abci-mixed-split-replay/`, rebuilds
serially, runs authored Rust tests using the system test allocator, and compares
its outputs with this packet. `--write` is only for deliberate packet regeneration.
Capstone/pyelftools/compiler versions, flags and source hashes are in comparison.json.

Controls reject one-bit changes at **each of 1,518 non-relocation bytes**, including
the renamed instruction operands, plus a changed extent. Each of 19 operand
mutations passes the relocation-only mask and is rejected by destination readback.
Nine further byte corruptions in the text and Location path/length/line/column
records are rejected by the constant comparator. Four separately compiled controls cover the older outlined library search,
equality on the wrong side, demotion below 31, and omitting returned-half demotion.
The first is a valid alternative with a different extent, not a semantic defect.

Two deterministic Rust tests compare both output halves against filtered input
rows, cover empty/singleton and 31/32/50/51/63/64/65/127/1024 boundaries, all selected
cutoffs, and physically wrapped rings. The ring test asserts that nonempty second
slices actually occur. They are implementation tests grounded in the statically
checked branch relation, not captured-code differential execution.

Exact successful verification output is retained in offline.log: `make doctor
verify`, `make reproduce`, packet replay. The manifest is checked separately. Full suite/catalogue
validation is delegated to the coordinator as requested. No shared registry,
production crate, old evidence, or milestone was edited.

Next bounded question: close the 2,267-byte tree-node split helper and its call
closure under this build profile; retain the 17-byte parent mismatch until a
compiler build reproduces it exactly.
