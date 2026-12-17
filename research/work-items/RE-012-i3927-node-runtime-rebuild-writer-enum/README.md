# RE-012 #3927: native writer enum cleanup, including unwind

Component: node-runtime. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
Independent MIT Rust experiment; no production crate, shared registry or gate edits.

## Gap and overlap

The coordinator snapshot omits worker12's previous packet from commit
`e8ad6225f7ed6481f347124b2c0c9ffd53644649`. Its complete original reports are
preserved verbatim as `previous-results.json` and `previous-instructions.txt`.
The previous raw Vec wrapper compiled to 238 bytes versus 254 in the node.
This packet prioritizes that drift and closes the native local compiled-effect
gap using the enum ordering already published in
`RE-012-node115-runtime-low-snapshot-cleanup/probe.rs` (EmptyA, Entries, EmptyB).
That packet already establishes a relocation-qualified 254-byte candidate;
its exact-copy registry includes the writer target as `node115-xcopy-5a55220`.
**No new function or byte coverage is claimed.** The added proof combines that
native enum candidate with complete instruction/branch and exceptional-path
checks previously performed only for the unequal-size wrapper. The old claims
are not silently relabelled as a matching build.

Component implementation paths, seed catalogue (no inferred address seeds),
byte catalogue, previous writer packet and low snapshot packet were inspected.
The experiment is contained here because original application enum identity
and runtime integration remain unknown. No unlicensed inferred source or
machine-code transplantation is used.

## Observations and inference

ELF virtual addresses: writer FDE `[0x5a3b560,0x5a3b699)` calls the full
cleanup FDE `[0x5a55220,0x5a5531e)` at `0x5a3b636`. Text file offsets are
VAs minus 0x1000. Replay derives FDEs, LSDA rows and xref bytes from the
full authenticated ELF. `instructions.txt` retains only the compared bodies.
`results.json` retains frame records, operand bindings, hashes, fault witnesses
and tools. Analysis is complete for this bounded local body, not its callers.

The enum drop returns for a negative first word, otherwise owns a vector of
296-byte entries. Each entry's optional 32-byte chunk vector is at +168;
capacity zero and the signed-minimum sentinel skip allocation release.
The 168-byte recursive Branch is at +0. On Branch unwind, compiler-generated
cleanup visits subsequent entries using Entry drop, releases the outer
allocation, and resumes the original token. A second cleanup unwind terminates.
These facts were known; the new check tests the actual matching compiled enum
body, including every local unwind edge, rather than assuming equivalent
exception behavior from equal normal-path output.

Names, enum type, variant ordering and undropped fields remain layout hypotheses.
Native layout tests execute only independently authored Rust with valid local
allocations. Noncanonical tags, impossible capacities and wrapped addresses are
static machine-predicate controls, not valid inputs to Rust's typed enum API.

## Reproduce

From the repository root on Linux x86-64 with offline pinned Rust 1.95.0,
Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-012-i3927-node-runtime-rebuild-writer-enum/replay.py
rustfmt --edition 2024 --check research/work-items/RE-012-i3927-node-runtime-rebuild-writer-enum/native.rs research/work-items/RE-012-i3927-node-runtime-rebuild-writer-enum/model/src/main.rs
git diff --check
```

No-argument replay rebuilds twice with distinct metadata, opt-level 3, ThinLTO,
overflow checks, 16 codegen units and emitted linker relocations. Builds are
serial with `CARGO_BUILD_JOBS=2`; dependencies are existing licensed vendored
jemalloc sources and the retained lockfile. Repository paths are remapped to
`/node115`. Outputs go only under ignored `work/re012-ten/`.
`--record` explicitly refreshes results; ordinary replay checks saved results.
Neither captured binary is executed. No network, service, key or OS descriptor
operation occurs. Native tests allocate and free local authored objects only.

`interpreter.py` is the independently authored static interpreter from the
previous worker12 packet; its exact case corpus is retained so comparisons are
commensurate. It reads both compiler and target instructions and LSDA, checks
helper argument addresses, clobbers caller-saved registers, and treats Branch
and Entry as opaque fault-injection effects. Deallocation is non-unwinding.
Stack push/pop are abstracted: native unwind ABI correctness is not established.
Existing Branch and Entry relocation-qualified comparisons are rechecked as
dependencies, not credited again. Allocator/termination internals remain opaque.

## Comparison and controls

Both complete linked native bodies must be deterministic. All 254 bytes are
compared; only seven actual linker relocation fields (28 bytes) are masked.
All 226 remaining bytes must agree. Each masked reference is bound to its
actual target: allocator, Branch, Entry, unwind resume or termination. Target
GOT entries use RELATIVE relocation resolution; resume uses its PLT import.
No register, instruction, branch or padding normalization is allowed.

Static differential cases cover zero through four entries, empty allocations,
capacity/sign/multiplication boundaries, mixed optional buffers, wrapping
addresses, each first fault and subsequent second faults. Every non-padding
instruction and both sides of every conditional branch must be reached in both
bodies. Branch inversion and LSDA-pad removal need distinguishing witnesses.
External-displacement corruption, digest corruption and truncation must fail.

The initial opt-level-2 experiment still produced 238 bytes and failed the
pre-existing Branch-size assertion. Its original failure is retained in
`opt2-negative.txt`; it is not reported as a successful replay. Opt-level-3
standalone no-LTO negative candidates remain reproducible at 238/222 bytes.
`native.rs` is that prior standalone experiment, whose allocation-failing shim
is never run as a runtime allocator.

## Results

No-argument replay passed 13,734 differential cases. Both bodies have 76 decoded
instructions, of which all 75 non-padding instructions and all 14 conditional
edges were reached. Each body has nine distinguishing branch/LSDA mutation
witnesses. All seven external displacement corruptions and all 226 independent
non-relocation byte corruptions were rejected. Complete extents are 254 bytes:
233/254 raw-equal, 226/226 equal outside the seven bound four-byte operands.
These are this experiment's measurements, not additional catalogue coverage.
The native layout and valid-owned-allocation test passed. Rust is
1.95.0 (59807616e 2026-04-14), Capstone 5.0.7.

## Validation and remaining limits

See `verification.txt` for exact receipts. `make doctor verify` failed before
edits at `verify_packets: Packet file digest mismatch:
src/clearinghouse/src/margin_tiers.rs`. Target authentication and import checks
passed before that unrelated shared packet failure. It is left untouched;
full-suite/catalogue validation remains the coordinator's responsibility.
No inventory or literal analysis changed, so `make reproduce` is not applicable.

No whole-component identity, original application type identity, native unwind
ABI, integrated caller behavior, allocator closure or whole-ELF equivalence is
claimed. The next question is whether actual writer states and caller ownership
satisfy the inferred enum's valid-state constraints. No acceptance gate changes.
