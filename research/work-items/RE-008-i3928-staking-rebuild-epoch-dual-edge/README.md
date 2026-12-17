# RE-008 #3928: simultaneous epoch-search and tree-iterator edge closure

Component: staking. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision and the three exact catalogue records inspected are retained
in `focused-records.json`, together with the empty seed-candidate record.
Static inspection only. No captured target code is executed or emulated.

## New result and scope

The prior epoch-search closure matches the caller/search pair but calls a tree
wrapper. The direct-tree-edge packet matches the caller/iterator pair but has a
285-byte search against a 283-byte target. This packet closes that specific
same-build gap: **one source build supplies the matching caller and both matching
direct callees**. The actual caller relocations name the matching search and
iterator definitions in its own archive. No separately mined bodies are used.

The new candidate retains the concrete binary search, invokes the tree iterator
directly, marks the search wrapper inline(always), and uses four codegen units
with LLVM inline threshold 75. These are experimental compilation settings, not
recovered node build provenance. The otherwise identical two-CGU build fails:
822-byte caller and 282-byte search; its 553-byte iterator still matches in size.
The earlier noinline wrapper's 285-byte mismatch is preserved in the prior packet.

All three target windows already have catalogue coverage. This is new combined
call-edge proof, **not new function coverage**, a production integration, or full
path identity. The diagnostic destructor is still an explicit opaque placeholder.
No prior evidence, existing Rust files, registries, generated files or gates change.
The existing source files are evidence-pinned; the new packet keeps an independent
candidate snapshot instead of editing them.

## Reproduce

From repository root, offline on Linux x86-64:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge/replay.py
sha256sum -c research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge/MANIFEST.sha256
```

No required arguments. Requires installed rustc 1.95.0, Python, pyelftools,
Capstone 5.0.7 and GNU ar. No Cargo dependency resolution or network access.
Compiler flags and rustc version are in `results.json`. Compiler invocations
run sequentially. The only executed programs besides analysis/build tools are
newly compiled authored Rust tests. Outputs and extracted objects go under
ignored `work/w36/epoch-dual-edge/`.

Replay checks the packet manifest and full target digest, parses the indexed
FDEs and their CIEs using pyelftools, decodes complete bodies with Capstone,
compiles twice, compares actual archive symbol definitions and relocations,
checks data references, runs positive/negative controls, and requires exact
agreement with the retained results. It is self-contained: no older packet,
historical Git object, machine-specific Cargo path or mutable registry hash is
needed. The relocation reader resolves an unnamed STT_SECTION only when exactly
one sized symbol starts at offset zero in that section; it does not infer a
callee from bytes. This is needed for the retained SEARCH_ABI static.

The same no-argument replay also passed in the isolated absolute repository root
`work/w36/epoch-dual-edge-relocated/`, containing only this packet and a read-only
hard link of the authenticated target. Results and compact original excerpts
were identical. No source path substitution or controls were disabled.

## Observations and comparisons

All coordinates are ELF virtual addresses, end-exclusive. `original.tsv` retains
compact original call/data operands; `results.json` retains exact bounds, FDE
addresses, full compiler bodies, hashes, actual relocations and internal CFG
edges. Each target body decodes completely; every direct branch lands on an
internal instruction boundary.

| Complete function | Extent | Equal outside relocations | Masks |
| --- | ---: | ---: | --- |
| Caller `0x36c8430..0x36c8776` | 838 | 826/826 | Three PLT32/-4 fields at +190, +580, +679 |
| Search `0x4551810..0x455192b` | 283 | 283/283 raw | None; no calls or RIP data |
| Iterator `0x37c5530..0x37c5759` | 553 | 537/537 | PC32/-4 at +526/+541; GOTPCREL/-4 at +532/+547 |

The caller's +190 relocation names its own `VecDeque::binary_search_by`
monomorphization, matching original call `0x36c84ed -> 0x4551810`. Its +580
relocation names its own `Iter::next`, matching `0x36c8673 -> 0x37c5530`.
Both complete callee definitions are compared in the same archive. The exported
SEARCH_ABI static still names a five-byte wrapper, but **the measured caller does
not call it**; the wrapper's own tail relocation is also checked.

Iterator Location references resolve to `0x646ebd8` and `0x646aa60`. Their full
24-byte layouts, 95-byte filename slices and R_X86_64_64/0 source pointer
relocations are checked against target RELATIVE entries. The locations are
534:47 and 161:36 in Rust alloc's btree/navigate.rs. The two panic calls resolve
through target slot `0x64df830` to `0x1680c10`; the panic implementation remains
unclosed. These data findings are inherited checks, not new ownership claims.

No byte padding, trimming, body transplants, linker-address forcing or target
operand insertion. All seven excluded fields are real object relocations;
all seven original destinations are checked independently. Raw counts are
retained alongside qualified counts. Full CFI/LSDA equality is not claimed.

## Positive and negative controls

The reused MIT boundary suites pass against the new source: 4,794 exact search
positions (duplicates, wrapping, empty rings, insertion gaps, u64 extremes),
18,900 caller cases across compact/tree representations, 76,528 tree
key/value/pointer comparisons across insertion/deletion/front/back/clone schedules,
and 5,266 ordered direct-Large-arm checks. These are compiler-source tests over
valid owned synthetic containers; they are not target execution or a policy for
malformed native memory. The prior test designs are credited, not claimed anew.

The comparator rejects every one of 1,646 single-byte changes outside relocation
fields, seven redirected target operands, seven wrong addends, seven wrong
symbol bindings, and ten corrupted Location/filename values. Hash authentication
is bypassed only for these in-memory comparator controls. Two separately compiled
source mutations (reversed search ordering and reversed direct tree traversal)
fail Rust assertions with exit 101. The old two-CGU candidate is also compiled
and rejected by the same complete-body/edge comparator. Neither a successful
compiler invocation nor an equal function length is accepted alone.

## Provenance, validation and limitations

`probe.rs` is adapted from the repository's MIT batch-3 probe and worker-36
search/direct-tree-edge candidates. `checks.rs` preserves the three prior MIT
boundary suites. Their origin paths and hashes are in `provenance.json`.
Rust alloc/core remain upstream Rust standard-library code and licenses.
The only candidate changes are source-level attributes/calls; no private inferred
source is copied. There are no new crates or external source dependencies.

`make doctor` and `make verify` passed; original final replay output is
`offline.log`, and exact validation commands are in `validation.txt`. Full suite
and catalogue checks belong to the coordinator. No inventory or literal
interpretation changes, so make reproduce is not required.

An exploratory attempt to replace the diagnostic placeholder using the existing
MIT error-drop candidate stopped before compilation: Cargo offline reported
`no matching package named anyhow found` (retained in `blocked-diagnostic.log`).
Networking was not used. Early replay development exposed an unnamed section
symbol in SEARCH_ABI; the strict resolution above fixes that parser omission.
The first result-generation run stopped because the expected snapshot did not
yet exist; all final replay runs check the frozen snapshot and manifest.

The caller's third edge `0x36c86d6 -> 0x36dae30` still has an 11-byte opaque
source stub against an 842-byte target. Ownership/layout of all error variants,
allocator failure, complete diagnostics/panic/unwind behavior, invalid pointer
states, original build provenance, placement and whole-node identity remain
unproved. No gate change or full path identity is requested. Next close the
actual diagnostic destructor with its offline source dependencies available,
while retaining both direct callee matches.
