# RE-001 #3929 w14n29: retain demangler label failure; recover init40

- Component: foundation (function map; concrete source ownership unresolved).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `1f0f5564c`, locally available `refs/remotes/coordinator/w14`.
- Branch: `codex/repair-w14n29`; initial checkout was clean. Prior branch and
  saved work were not modified. No fetch or other network operation was used.
- Task: reproduce the Wave-20 regression; fix only if requirements remain intact,
  otherwise recover a distinct function in the affected component.
- Changed scope: this new packet only. Tests, implementation, shared proof,
  registry, old evidence and progress gates are unchanged.

## Blocker and decision

`regression.log` preserves the requested focused run: 10 tests, nine passing,
`test_verify_passes` failing at consolidation's exact registry/merge comparison.
Recomputing `plan` and `apply_placements` identifies exactly two different rows;
`drift.json` retains both full row versions. Their only different field is label.
This result is derived from current on-disk inputs, not historical Git objects.

The current rows at 0x5c47e7f and 0x5c47f6d have the same label, which calls both
`print_const::{closure#6}` and even embeds 0x5c47f6d in both labels. The retained
`RE-002-node115-demangle-layout-link/linked-comparison.json` instead identifies
separate `print_paths_0` and `print_consts4_0` source instantiations. The original
merge labels also conflate the instantiations (both say `print_paths_0`). Neither
side's labeling is a sound replacement for the other.

Crucially, the actual bodies are different: at function-relative instruction
+94, their direct calls go to 0x5c4a18b and 0x5c4ae5f respectively. These values
are decoded from the authenticated ELF, match the focused report's bindings,
and differ even though both complete extents are 238 bytes. `demangle.asm`
preserves both disassemblies; nearest-symbol headings from objdump are not names.
The focused source slices match their respective target bodies without masks.
Source naming is evidence from the retained compiler report; the stripped
binary independently establishes the call-target distinction, not Rust names.

Ignoring labels or accepting these two IDs specially would conceal a real
provenance discrepancy. Fixing the current registry and pinned consolidation
proof is outside this task's authorized edit scope. The regression remains
failing, with no expected-failure marker or bypass. Per the assignment, this
packet instead recovers a new actual function in foundation.

## New recovery: complete FDE [0x452bb30, 0x452bb46)

Coordinates are original ELF virtual addresses; file offset 0x452ab30.
The 22-byte body has SHA-256
`010dce1ef1bcf5283bf456e9af65a0195e59c1310a908357a71a5be504592ef3`.
`function.json` and `initializer.asm` retain bytes and six decoded instructions.
`replay.py` reads the actual ELF `.eh_frame` FDE independently of ignored indexes,
checks executable section membership, and verifies complete instruction coverage.
The existing foundation ownership ledger marks this exact extent `open`, owner
`?`, evidence `-`; a focused search found only residual/ownership ledger leads,
not an implementation or prior semantic recovery. Current byte-window registry
has no overlapping owner. This packet registers no new window.

Observed instruction effects, assuming RDI points to a writable 40-byte region:

1. Return the incoming RDI pointer in RAX.
2. Clear XMM0 with XORPS.
3. Store 16 zero bytes at offsets 0..15 (MOVUPS, no 16-byte alignment requirement).
4. Store little-endian u64 value 8 at offsets 16..23.
5. Store 16 zero bytes at offsets 24..39.
6. Return, with no helper call, conditional branch or stack adjustment in the body.

This establishes the complete straight-line memory contract, not a recovered
Rust type. An initializer returning an output pointer is a descriptive inference;
a struct name, allocation interpretation, ownership and public API remain unknown.
A complete scan for E8 relative-call candidates in `.text` found none targeting
this function (`xrefs.log`). It does not exclude indirect calls, address-taken
references, tail jumps or other incoming edges. No no-callers claim is made.

## Reproduce and controls

Run from repository root on Linux with Python 3.12.3, capstone 5.0.7,
pyelftools 0.33, GNU objdump/readelf 2.42 and the retained #115 artifact:

```sh
python3 -B tools/run_tests.py tests --only test_wave20_consolidation_115.py
python3 -B research/work-items/RE-001-i3929-w14n29-init40/replay.py
make verify
git diff --check
```

Inspection commands included `make doctor verify`, focused `rg` over the
ownership ledger/work items, and:

```sh
objdump -d -Mintel --start-address=0x452bb30 --stop-address=0x452bb46 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5c47e7f --stop-address=0x5c4805b artifacts/node/115/hl-node
```

The existing ignored `work/index/node-115-fde.tsv` located candidates; it was
not regenerated or treated as the proof of extent. Reproduction needs no index,
Git history, full-registry hash, absolute checkout path, external service or
captured target execution. Native disassembly and Python parsing only.

Replay controls reject a changed target identity, one bit flipped in each of the
22 initializer bytes, truncation, extension, changed extent, and an injected
partially overlapping registry owner. For each demangler body, mutations to the
first byte, call displacement and final byte are rejected (six more controls).
It verifies unique current ownership of the two registered demangler extents,
focused retained rows, and source/target bytes independently. The manifest pins
all packet files except itself. Current registry data are read, never rewritten.

## Results, limitations and next step

`replay.log` records the positive replay with controls. `verify.log` preserves
`make verify` failing because an existing packet pins a different digest for
`../../../src/node115-base/src/l1_map.rs`; artifact signatures and imported files
pass first. `make doctor` reports analysis ready, exact rebuild not ready,
Ghidra unavailable, rustc 1.95.0 available and 1.94.1 unavailable. These
pre-existing environment/provenance findings were not repaired here.

One complete FDE / 22 bytes has newly recovered static effects; no compiled Rust
comparison, source equivalence, behavior execution, helper ownership or full
foundation denominator is claimed. No normalization masks, binary transplantation,
new implementation or gate changes. Full suite belongs to the coordinator and
was not run. The requested regression is still a real failure.

Next: an authorized owner should reconcile both demangler labels with distinct
compiler symbols and target call bindings in the registry and shared replay,
then rerun the unchanged exact check. For init40, resolve address-taken/data
references to identify the caller and concrete output type before implementing.
