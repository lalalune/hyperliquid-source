# RE-001 #11364 / #3929: slab and level serializer unwind closure

Component: orderbook. Worker 21. MIT packet; static Linux x86-64 analysis only.
Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision is recorded in `selection.json`; the checkout was clean and
switched to the supplied coordinator/w13 ref without fetching.

## Bounded question and selection

Can the largest remaining usable orderbook packet supply its missing complete
function unwind correspondences? `selection.json` preserves the exact open row
for `RE-006-node115-orderbook-serde-types`: 34 starts, 2,352 FDE bytes, no LSDA
bytes. The larger relocations-wave1 family was already handled by worker 21.
The selected starts do not overlap the previous orderbook-family or order-decoder
packets, the bulk results ledger at selection, or the reserved address. Previous
worker starts are frozen explicitly; replay requires no historical Git objects.
No shared source, registry, catalogue or existing evidence was modified.

`focused-records.json` freezes only the 34 relevant original records, including
full extents, labels, compiled body hashes and operand records. `inputs.json`
pins the precise compiler dependency-file source closure, Cargo manifests and
lockfile, local dependency license/readme files, and four comparator modules.
It does not pin a full shared crate, registry or generated catalogue. All build
inputs are already present and licensed in the checkout. The existing MIT Rust
harness is reused unchanged; this packet introduces no new semantic recovery.

## Observations

All 34 complete functions (18,970 body bytes) bind to rebuilt Rust outside actual
object relocation fields, and all have exactly equal range, CFA program, CIE,
personality, LSDA presence and type entries. There are no padding-only results.
Both sides lack an LSDA for every selected function. This is a checked absence,
not a missing-table parse assumed to succeed.

`results.json` preserves each ELF virtual start/end, target body digest, compiled
body digest, symbol, object digest, every raw differing offset, relocation field,
resolved operand, full decoded unwind record and FDE position. The comparison
uses the shared unwind reader without changing its behavior. Link-time pointers
are resolved by identity; code masks cover only actual object relocation fields.
There is no code transplantation, alignment cropping or synthetic padding.

The 16 slab-entry functions each have two matching compiled symbols, instantiated
with opaque OrderA and OrderB; the remaining 18 level serializers have one.
All 50 candidates are retained. Operand checking additionally verifies target
constants, direct-call FDE boundaries, and available callee bodies using the
original serializer verifier. Some callee bodies remain unequal (80 operand
observations across these 50 candidates); `callee_equal: false` is preserved.
Those stand-ins are not repaired or treated as native callee recovery.

The body at `0x2404b10..0x2404e87`, for example, still has two valid code/unwind
candidates. Rebuilding does not identify which opaque order type the target used.
Existing labels for slab entries and levels are attribution leads inherited from
the original packet, not fresh proof of all field meanings or ownership.

## Replay and controls

Run at repository root, with no arguments:

```sh
python3 research/work-items/RE-001-i11364-w13n21-slab-level-serde/replay.py
python3 research/work-items/RE-001-i11364-w13n21-slab-level-serde/isolate.py
```

The first command verifies input digests and the full target digest, builds with
installed rustc 1.95.0, an empty temporary Cargo home, `--offline --locked`, two
build jobs and `RUSTFLAGS='-C save-temps'`, then checks all 34 functions.
The original manifest sets opt-level 3, overflow checks, ThinLTO and 32 CGUs.
Temporary output is removed. No registry download or captured executable runs.
Only compiler/build-script tools execute; the resulting serializer program is
not executed. Versions are recorded in `tools.txt`.

For every candidate, the replay rejects short and long bodies, mutations at the
first and last unmasked bytes, and mutations to each compared unwind field:
range, CFA, CIE, personality, LSDA and types. A relocation-field mutation is the
positive normalization control. Three malformed LSDA encodings are rejected.
These are comparator boundary/corruption controls, not behavioral orderbook tests.
The original focused serializer test also validates recorded operand controls.

The isolation command copies only this packet, its pinned inputs and the target
into two different absolute paths under ignored `work/w13n21/`. Each executes a
fresh offline build and every replay assertion. It preserves full reports there
and compares complete code hashes, raw difference offsets, relocation fields,
resolved target operands, unwind records and controls. Symbol hash suffixes,
object identity and FDE order are intentionally compared separately as provenance,
not required to be path invariant. `path-replays.json` records both report hashes
and the original per-candidate object identities/positions.

## Validation and limitations

`validation.log` preserves doctor/verify, reproduce, focused tests, initial
failures and successful isolated comparisons. Doctor reports the analysis tools
available but no Ghidra and no rustc 1.94.1. Installed rustc 1.95.0 is used.
`make doctor verify` and `make reproduce` passed. Seven tests passed with:

```sh
python3 -m unittest -v tests.test_orderbook_serde_types_115 tests.test_unwind_comparison_115
```

The first test command misspelled `test_unwind_comparison_115` as
`test_unwind_compare_115`; that import failed and is retained. The initial isolated
whole-report equality assertion also failed: the same complete body moved from
FDE index 3 to index 2. All substantive replay assertions had passed. The corrected
comparison retains and reports object-position differences, while requiring all
code, operand and unwind comparisons to remain equal. No replay control was removed.
Two isolated-path runs then passed. Final verification and catalogue status are
recorded in `final-checks.log`; no unsharded full test suite was run.

This closes missing unwind comparisons for an existing code-matched family.
It is not a new function-coverage or milestone claim. No numerical completion
credit or gate update is requested. Opaque OrderA/OrderB/Level serializers,
remaining callee identity, helper closure, data/vtable closure, runtime panic
behavior, final production linkage and whole-node equivalence remain unresolved.
Next: reproduce the still-open workspace orderbook family with exception tables,
retaining its allocator/linkage gaps rather than substituting a production claim.
