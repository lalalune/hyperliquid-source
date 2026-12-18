# RE-001 #11364 / #3929: orderbook serde family unwind binding

Component: orderbook. Worker 21, coordinator/w15 base
`75ac873a2a21732445f18a81b10253ae1b1e398e`.
Sole target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked ELF virtual addresses; ends are exclusive.

## Result and selection

This packet supplies fresh full-function source builds and the previously absent
unwind comparisons for the orderbook serde family. `selection.json` freezes the
34 selected records and their exact `open.tsv` row. They were absent from the
bulk `results.tsv` at this snapshot. This is the largest listed remaining
orderbook packet after excluding the relocation/rebuild family already handled
in `RE-001-i11364-w11n21-orderbook-family`. No selected start overlaps that prior
packet; a focused search of unwind/#11364 README files found no duplicate.
No shared registry, existing packet, source file or progress gate changes.

Every selected complete native body binds outside actual four-byte relocation
operands. Every range, CFA program and CIE matches exactly. Both target and
compiled records have **no personality and no LSDA** throughout this family;
there is no missing exception table to reconstruct for these selected functions.
No padding normalization is needed. This is a new family-level unwind result,
not new serialization semantics or newly matched implementation coverage.

`expected.json` retains complete target/compiled unwind fields, target code
hashes, freshly compiled body hashes, differing code offsets, relocation kinds,
addends, destinations, checked constants and available callee-code comparisons.
For example, `0x23f89e0..0x23f8c0d` is a complete 557-byte FDE with equal CIE/CFA
and absent LSDA. Its `collect_map` call remains unequal (`callee_equal: false`);
the caller's unwind equality does not close that helper gap. Distinct code-bound
twins are preserved. Function names alone do not identify their target owner.

## Source, dependencies and replay

The immutable packet-local `harness/` is a byte-identical copy of the existing
independently authored MIT source in
`RE-006-node115-orderbook-serde-types/harness/`. `provenance.json` records each
source hash and the full compiler identity. Existing manifests pin that source;
none of those files were modified. This packet does not claim to have newly
authored their semantics. External dependencies retain their original licenses.

From repository root, no arguments or network access are required:

```sh
python3 research/work-items/RE-001-i11364-w15n21-orderbook-serde/replay.py
python3 research/work-items/RE-001-i11364-w15n21-orderbook-serde/path_replay.py
(cd research/work-items/RE-001-i11364-w15n21-orderbook-serde && sha256sum -c MANIFEST.sha256)
```

The first command builds using rustc 1.95.0, LLVM 22.1.2, edition 2021,
opt-level 3, overflow checks, ThinLTO, 32 codegen units and `-C save-temps`.
Cargo runs `--release --offline --locked`, with an empty temporary Cargo home,
two build jobs and vendored path dependencies. Only native post-ThinLTO objects
are inspected; bitcode inputs are excluded. Neither the target nor the compiled
harness executable is run. Temporary build directories are inside this packet
and are removed automatically. Tool versions are in `provenance.json` and
`doctor.log`; exact build commands are in the replay.

`inputs.json` pins the 283 specific dependency source, manifest, license and
analysis-tool files needed here. Rustc dep-info is independently checked in
Python against those files after every build. No whole shared crate, mutable
catalogue, registry digest or historical Git object is required. The selected
source-body digest must also reproduce from a fresh build.

`path_replay.py` copies only this packet, the pinned inputs and the authenticated
target into two repository-shaped temporary directories at different absolute
paths, then runs the same replay from each root. It does not use another checkout
or Cargo cache. `path-replay.log` records identical report hashes.

## Controls and a retained negative result

For every code-bound candidate the replay rejects shortened and extended bodies,
first/last unmasked-byte corruption and removal of a real differing relocation.
A mutation inside an actual relocation operand is a positive normalization
control. Separate mutations of range, CFA, CIE, personality, LSDA and type identity
must be detected. In particular, inserting a fictitious LSDA into these table-free
records fails. These are comparison controls, not executed orderbook behavior or
an LSDA parser exercise on cleanup-bearing functions.

An initial isolated build failed exact report comparison because anonymous data
labels and ThinLTO symbol hash suffixes depend on the absolute source path.
`path-drift.json` retains all 88 raw label differences. Python comparison found
no change in any other field: code digests, operand offsets/kinds/addends,
destinations, checked constants, callee comparisons, source dependency paths and
unwind fields were identical. Report labels now omit only anonymous hashes,
Rust terminal symbol hashes and LLVM numeric suffixes. Anonymous indices and
actual symbol names remain; explicit controls check they are not erased. This
label normalization neither masks additional code bytes nor establishes data or
callee identity. All code/unwind corruption controls remain enabled.

Initial exploratory scans also rejected a bitcode `.o` as non-ELF and found no
literal full-symbol match after copying the harness. The final replay explicitly
filters ELF objects and requires complete code/operand binding after symbol-shape
selection. No failed target or compiler byte comparison was waived.

## Verification and limits

`make doctor` passed, reporting static analysis ready but exact rebuild not
ready; Ghidra and rustc 1.94.1 are unavailable. `make reproduce` passed.
`python3 tools/run_tests.py --only test_orderbook_serde_types_115.py` passed both
focused tests. Packet replay and the two isolated path replays passed, including
all controls. Logs are retained. No unsharded full suite was run.

`make verify` authenticates the target and imports, then fails on a pre-existing
packet digest mismatch for `../../../src/node115-base/src/l1_map.rs`.
The source was not edited here. `verify.log` preserves the failure; repository
verification is not claimed green. `make catalogue-check` also fails on the
pre-existing evidence digest for `RE-004-i3908-a-perp-amounts/records.json`.
`catalogue-check.log` preserves it; `baseline-failures.json` confirms both
affected files equal HEAD. Packet manifest and staged whitespace checks are run
before commit.

Original model limits remain: orders, keys and levels contain opaque stand-ins;
not all callees reproduce, and source form/CGU organization is not recovered.
Relocation target addresses and selected string constants are observed, but
unresolved helper bodies, vtables, general data content, linked-image ABI,
actual error/unwind behavior and whole-ELF identity remain open. The copied
harness is an analysis model, not a production orderbook. No completion gate or
numerical coverage credit is requested.

Next: rebuild the remaining workspace-ThinLTO cleanup-bearing family with
licensed local dependency closure, preserving call-site segmentation differences
separately from object-end padding.
