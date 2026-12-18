# #3921: subAccounts collector compiler boundary

Agent `bx_f8vypmgd_agent-3`, Info API Slice A. Target Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `9b586d10f9`. Independently authored MIT Rust compiler probe.
Only this packet changes. No registry entry or acceptance-gate change.

## Bounded result

The existing ownership and rebuild-subaccount-reader packets establish the
reader, row construction and safe collection semantics. This packet measures
three native-code candidates for the still-unmatched collector
`0x234e4a0..0x234e5ed` (333 bytes), rather than duplicating their semantic claim.
The live main and sharded registries were checked before selection: none
contained a window starting at this address. Its caller at `0x297ada8` and
ownership attribution are established in
[the ownership packet](../RE-012-i3921-info-api-ownership-subaccount-rows/README.md).

| Committed source configuration | Object function size | Result |
| --- | ---: | --- |
| `--cfg slice_input` | 297 | unmatched |
| `--cfg borrow_capture` | 319 | unmatched |
| default, mapped iterator with moved captures | 315 | unmatched |

Each configuration is built twice in separate directories. Complete symbol
bytes, hashes and unapplied ELF relocation records are saved in records.json.
Every pair agrees. There are **zero matched FDEs and zero credited bytes**.
No relocation mask, linked address placement or target-derived operand is used.
An extent mismatch is rejected before any proposed equality credit.

## Observations and inference

The replay authenticates the complete ELF and reads the collector's actual
.eh_frame extent with the repository parser. original.txt preserves its entire
instruction stream. It independently checks the 64-byte input stride, 344-byte
output stride, shift by six, empty aligned pointer, constructor call and unwind
cleanup call. Four corrupted instruction operands fail these checks.

The slice-input build receives pointer and length separately. Both generic
iterator builds instead load start/end words from the input object and derive
count by subtraction and a shift by six, as the target does. Moving the closure
captures removes the borrowed-capture indirections. This narrows the source
shape; it does not prove the target's original source type.

All candidates still use Rust's default allocator shim and an unresolved
`construct` function with GOTPCREL calls. The target uses a size-only allocation
call at 0x234e4fa and a direct constructor call at 0x234e54c. Register allocation,
branch layout, helper bodies, actual row ownership and exception metadata also
remain open. `Output` is a size/alignment probe with an opaque destructor, not a
reconstruction of the nested response fields. The helper fixtures are used only
in tests and cannot establish native helper equivalence or synchronized-state
API correctness. No captured binary executes.

## Reproduce

From the repository root, Python 3 with Capstone and pyelftools, rustc 1.95.0:

```sh
p=research/work-items/RE-015-i3921-subaccount-collector-codegen
python3 "$p/verify.py" --rebuild
CARGO_TARGET_DIR=work/agent3-collector/target cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier always rebuilds; `--record` explicitly regenerates records and
original.txt. Rust flags are edition 2024, opt-level 3, overflow-checks=yes,
crate-name collector_probe, default PIC and unwind, object emission. It runs
three tests for each of six builds: layout, ordered results at counts
0/1/2/20/21/64, and constructor failure after 0/1/3/21 successful rows. The last
test requires each completed row to be released once. Three compiled mutants
swap state/context, skip the first input, or omit release; all fail.

## Evidence

Change types: non-ui

Test results: offline.log records the actual rebuild, 18 positive Rust test
executions, seven rejected controls, and three Cargo tests. These are fixture
and compiler tests, not target runtime differential tests.

Proof of change: repeatable native-code measurements distinguish the slice
argument and two iterator capture forms, preserving all three negative results
and unresolved relocation symbols for the next compiler comparison.

Runtime logs: offline.log. Static target analysis only; test executables are
independently authored source with synthetic rows.

Next bounded question: use the established concrete response ownership types
and allocator implementation to compare the moved-capture collector. Direct-call
visibility and cleanup-helper equivalence must close before byte credit.

Repository checks: make doctor, make verify, make reproduce, and the overlap
checker passed. make catalogue regenerated previously stale aggregate tables;
those unrelated byte-count changes are not credit for this packet. The full
make test suite was stopped during module 8 of 3,443 after seven modules passed;
no full-suite pass is claimed. Packet rebuild and Cargo tests passed in full.
