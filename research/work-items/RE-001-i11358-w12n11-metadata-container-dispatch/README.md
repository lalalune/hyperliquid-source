# RE-001 / #11358 / #3929: indexed metadata container dispatch

Component: node-runtime startup/state handoff. Worker 11, iteration 12.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The inspected coordinator snapshot is recorded in `base.txt`; no fetch occurred.
All new source is independently authored MIT. No shared implementation changed.

## Result and scope

Recovered the complete dispatch and release contract of `0x4d51ec0`, with
explicit boundaries for its four delegated helpers. The implementation covers
normal returns and release ordering on helper unwind. It does not implement
the object/array decoder bodies, error formatter or native Value destructor.
This is a new Rust recovery of an uncovered dispatcher, not a second recovery
of the earlier `0x57c3920` metadata-content gate.

The existing catalogue has no window starting at `0x4d51ec0`, and searches of
source and work items found context references but no Rust implementation for
this function. The nearby `0x4e258d0` was rejected as a candidate because the
catalogue already contains `alt-state-type-4e258d0`. The relevant unwind entry
(index 93723) is frozen in `evidence.json`, with its actual FDE and CIE records;
no whole catalogue or historical Git object is a replay dependency.

## Startup connection

The existing mode-2 route verifier was rerun successfully (`startup-replay.log`).
It follows CLI tag 2 and its mode byte through the configuration/poller copies
into `0x2af0660`, proves the mode-2 branch polls `0x2af45f0`, and follows the
completed state pointer at result +0x380 through the metadata check to engine
builder `0x5a6bfb0`. This uses the joined state-building route, not the separate
local `abci_state.rmp` loader at `0x3c12800`. Its aliasing and callee assumptions
remain; this packet does not claim a new proof of the entire startup graph.
See [mode-2 route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md)
and its linked state provenance records.

The new replay directly checks the following focused edges against the full
#115 digest, independent of historical Git objects:

* `0x2af07aa..0x2af07cb` loads the restored state pointer, reads its +0x18 word,
  calls relocation slot `0x64e7468` (RELATIVE addend `0x595aff0`) and tests the
  returned handle.
* `0x595b0e7` calls the metadata decoder boundary `0x50d9c50`.
* `0x50d9f55` calls content gate `0x57c3920`, which at `0x57c3950` calls the
  new target `0x4d51ec0`. Its literal argument at `0x935f75` is exactly the
  20-byte `IndexedArtifactSerde` name.

These are static call edges, not proof that every input reaches every call.
Earlier branches and delegated operations inside `0x50d9c50` are opaque here;
no cryptographic operations or analysis were performed. The existing
[metadata visitor](../RE-009-node115-node-metadata-visitor/README.md) replay
also passed (`field-context-replay.log`), as contextual validation only.

## New observations

All addresses are ELF virtual addresses. The FDE is `[0x4d51ec0,0x4d51fb5)`:
245 bytes, decoded without gaps. Normal-entry reachability contains 57
instructions and one return; the complete extent has 69 instructions,
including a separate cleanup landing pad. Raw GNU disassembly is retained in `raw-disassembly.txt.gz`.

1. Save input first qword in R12. For nonnegative values the dispatch selector
   is 5; for negative values it is the first qword XOR `0x8000000000000000`.
   Selector 4 invokes the array decoder at `0x4e253d0`, passing input +8.
   Selector 5 invokes object decoder `0x4e26cc0` with a stack copy of all
   72 bytes. Thus exact tag `0x8000000000000004` is the array case; every
   nonnegative first word and exact negative tag `0x8000000000000005` select
   the object decoder. Other negative tags reject.
2. Both successful delegation arms pass through the caller's output pointer
   unchanged. The dispatcher does not reinterpret the callee's result tag or
   payload. The object argument is a copy; the array descriptor is a pointer
   into the original input.
3. The rejection arm calls `0x4d516e0` with original input and expectation
   descriptor `0x649b9b8`. It stores the returned handle at output +8 and
   the full qword 7 at output +0. It leaves the rest of the output untouched.
4. The release predicate is based on the saved original R12: release exactly
   when that word is negative and not the array tag. The normal path calls
   `0x4df4ca0` at `0x4d51f57`. The landing pad repeats the same predicate
   before the call at `0x4d51fa2`, then resumes unwinding at `0x4d51faa`.
   Nonnegative object and array delegation must not be released again by this
   wrapper; negative selector 5 is delegated and then released, including unwind.

“Object”, “array”, “invalid type” and “release” are semantic labels supported
by the caller/Value layout and existing decoder records. The saved-tag
predicate, copy extents, pointer offsets, output stores and calls are direct
observations. Original Rust type names and exact ownership types remain inferred.

## Rust and comparison

`dispatch.rs` is a safe Rust function over fixed-width descriptors and injected
helper methods. A release guard expresses the observed normal and unwind
cleanup. `tests.rs` checks full-width selectors, neighboring array tags, every
selector-bit flip, preservation of helper output, input aliasing versus copying,
error payload width, untouched output tail, release after an input mutation,
and injected helper panics. Native allocations are never constructed from the
synthetic descriptor words. Out-of-domain tag stress cases test dispatch math,
not the safety of passing malformed native Values to captured code.

`compare.rs` provides an actual compiled Rust comparison: 78 selector cases
match the instruction-derived branch/output table in `comparison.tsv`.
This is a static contract oracle from the pinned comparisons and stores, not
independent target execution. No binary was emulated. It is not machine-code
identity, end-to-end decoding equivalence or an ABI-layout match. No masks,
relocation filling, transplanted bytes or coverage credit are used.

The nine source mutants compile successfully and are rejected by Rust test
assertions (exit 101). `mutations.txt` retains their raw test output. The local
instruction comparator rejects 245 single-byte changes with the whole-ELF
hash check deliberately bypassed for those controls. These are evidence
integrity controls, not 245 independent semantic proofs. Default replay always
checks the full artifact digest before any interpretation.

## Reproduce

From repository root, with the installed Linux toolchain:

```sh
p=research/work-items/RE-001-i11358-w12n11-metadata-container-dispatch
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No required arguments, network, Cargo graph or historical objects. Inputs are
this packet plus `artifacts/node/115/hl-node`. Python uses pyelftools and
Capstone 5.0.7. Rust compilation uses `rustc --edition=2024 -C opt-level=2
-D warnings`; tests add `--test`. Only newly built Rust probes execute.
Versions are in `tools.txt`. Scratch output stays under ignored `scratch/`.

The same replay passed in two absolute roots, the assigned checkout and
`research/work-items/RE-001-i11358-w12n11-metadata-container-dispatch/scratch/isolated`
inside it. The isolated root contained only five packet inputs and a hard link
to the read-only artifact, with no shared source, catalogue, Git history or
tools directory. Comparison rows were byte-identical. See `isolated-replay.log`.

## Review correction

The first Rust draft and its initial boundary oracle incorrectly treated every
negative non-array tag as rejection. Final review of the selector-5 comparison
caught `0x8000000000000005`: it delegates to the object helper and releases
afterward. Both artifacts were corrected before finalization. A dedicated
return/unwind test and ninth source mutant now enforce that exception. The
comparison oracle computes the actual sign-dependent selector before choosing
a branch. Earlier seven-test results are superseded by the retained final
eight-test logs. This is why the comparison remains a reviewed static model,
not an independent execution oracle.

## Validation and limits

`make doctor verify` passed (`preflight.log`). Doctor reports missing optional
Ghidra; installed static tools suffice. `make reproduce` passed for both
retained inventories (`reproduce.log`). The new replay passes eight Rust tests,
nine source mutants, the 78-row comparison and all local corruption controls.
The two focused existing replays passed. Repository-wide tests were not run;
changes are confined to this new packet. Manifest and diff checks accompany
this packet's commit.

Full node acceptance, real checkpoint decoding and production startup remain
open. No acceptance gates or numerical reconstruction credit are requested.
The helper implementations, native allocation/destruction, exact diagnostic
text, asynchronous states, double-panic behavior and whole-ELF closure remain
unresolved. Helper release is assumed non-panicking, and the callback model
assumes non-aliasing output/input and ordinary SysV preservation as observed.
The next bounded question is the object decoder `0x4e26cc0`'s complete duplicate,
missing-field and trailing-input behavior on this same startup metadata path.
