# RE-001 / #11364 / #3929 — ABCI watcher family unwind

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses. Worker 13; only this new packet
is changed. No registry entries, gates or completion credit are changed.

## Question and result

Does the previously code-compared ABCI line-count watcher family also reproduce
its function-level unwind and exception tables? **Yes**, for the six complete
bodies below. The bulk `open.tsv` identified this family as `not-built`; none
of these addresses was in `results.tsv` at the snapshot in `novelty.txt`.
The prior watcher packet explicitly left unwind and LSDA untested. This does
not repeat the prior worker's visitor/list family.

| Role | Start | Code bytes | LSDA bytes | Unwind result |
|---|---|---:|---:|---|
| watcher loop | 0x2c7d950 | 505 | 57 | equal |
| short backtrace wrapper (std) | 0x2c7bb80 | 6 | absent | equal |
| spawn call adapter (std) | 0x2d47e30 | 83 | 25 | equal |
| shared path drop (alloc) | 0x5a8bd70 | 57 | absent | equal |
| check_lines (base) | 0x1563bc0 | 336 | 19 | equal |
| read_file_to_string (base) | 0x1502320 | 252 | 18 | equal |

These are a bounded family, not whole ABCI or first-party-only coverage. Ownership
comes from the prior compiled symbols and caller chain; the six-byte wrapper
has only two bytes outside its relocation and cannot independently establish
source identity. Complete FDE bounds are checked against compiler symbol sizes.

## Observations

`raw-target.json` retains full target code, FDE and CIE bytes. `results.json`
retains decoded comparison fields, LSDA bytes, call-site rows, personality and
type entries. All range, CFA, CIE, personality, LSDA and type comparisons are
equal; no end-of-object padding exception is needed in these builds.

For example the check at 0x1563bc0 has LSDA call-site rows `(0,126,0,0)`,
`(126,44,304,0)`, `(170,166,0,0)`: its cleanup landing pad is at function-relative
304. The watcher includes cleanup pads at offsets 409, 411, 442 and 466, and an
action-bearing pad at 499. The compiler reproduces those offsets and actions.
These are static observations, not captured execution traces.

`selected.json` contains only the exact six prior compiled records used, including
relocations and destination bindings. `inputs.sha256` pins target, source probes,
imported comparison modules and the eight required vendored dependency trees.
It does not pin the whole registry, catalogue or a shared implementation crate.
The sources are the repository's MIT independent watcher probe, with its
licensed local anyhow/parking_lot dependencies and rustc 1.95 standard library.
`behavior.rs` is newly authored MIT test code; it imports the same code-bound
`check_lines` implementation and supplies offline callbacks.

## Comparison and controls

The replay builds with the prior rustc recipe: edition 2024, opt-level 3,
overflow checks enabled, panic unwind, ThinLTO and the original codegen-unit
choices. Exact flags are in the pinned `record.py`; tool versions in `tools.txt`.
Objects and captured ELF are parsed, never executed. Only the new Rust test
executable is run; no watcher thread or filesystem reader is invoked by it.

Code comparison requires complete size, exact source/target body hashes and
byte equality outside actual ELF relocation fields. Field offsets, widths,
kinds and addends must equal the selected records. Each target rel32 is read
back using `start + field_offset - addend + signed_operand`; effective addresses
and GOT destinations must match the recorded bindings. Only those actual fields
are masked, not arbitrary immediates, branches or whole instructions. The
focused prior replay additionally rebinds the symbols and constant payloads.

The shared unwind comparator resolves link-time CIE personality and LSDA
pointers; type pointers are compared by resolved identity. Everything else in
the compared records remains exact. The tool can distinguish four terminal
DW_CFA_nop bytes, but this family did not require that allowance.

Controls in the new no-argument replay:

- Every unmasked code byte is individually flipped and rejected. Every rel32
  operand is changed and fails the exact destination rule.
- Each compared unwind field is corrupted and detected separately.
- Every proper LSDA prefix is rejected, as are invalid encodings, table extent,
  a cyclic action link and an invalid FDE augmentation width.
- CFA tests retain zero-valued operands (including fixed-width and expression
  operands); truncated ULEBs, fixed fields, blocks and unknown opcodes fail.
- Four offline Rust tests cover count-error early return, empty/Unicode/NUL
  paths with zero/max counts, ignored tolerance errors, callback unwinding and
  recovery. These are source-harness tests, not target-execution evidence.

The focused original replay rejects all five source controls: changed interval,
lock held during the check, tolerance read despite count failure, missing trim,
and end-only trim. Its retained raw results are in `focused.log`. The earlier
source semantics are reused, not claimed as newly recovered here.

## Replay and validation

From repository root, no arguments:

```sh
python3 -B research/work-items/RE-001-i11364-w12n13-watch-unwind/replay.py
python3 -O -B research/work-items/RE-001-i11364-w12n13-watch-unwind/replay.py
python3 -B research/work-items/RE-009-node115-abci-line-count-watch/record.py --out research/work-items/RE-001-i11364-w12n13-watch-unwind/.build/focused
python3 -B -m unittest tests/test_abci_line_count_watch_115.py
```

`offline.log`, `optimized.log`, `isolated.log`, `focused.log` and `tests.log`
preserve results. The isolated replay uses a second absolute root under this
packet's ignored `.build/isolated-root/`. To recreate it, copy only the files
listed in `inputs.sha256` preserving repository-relative paths, then copy this
packet excluding `.build` and run its replay. No historical Git object, external
checkout, shared build cache or networking is required. Both locations reproduce
`results.json` exactly. Compilation products remain ignored.

`make doctor verify` passed before analysis (doctor reports analysis ready,
not exact rebuild ready; Ghidra unavailable). The following attempted read of
the absent prior w11 packet README failed, without altering it. `make reproduce`
passed; `reproduce.log` retains the output. See `checks.txt` for final checks.

## Limits and next step

The lazy initializer and line counter remain opaque stand-ins. Caller location
constants remain explicitly unequal, as recorded in the original packet.
Symbol/address bindings do not establish recursive callee body identity; the
reader's error closure was not a body match in the earlier work. Equal metadata
is not source uniqueness, whole-ELF placement, runtime compatibility or integrated
node equivalence. No original target binary was run. Next work should select a
different open family or close a real callee, not repeat these records.

## Evidence

Change types: non-ui

Proof of change: newly rebuilt function-level unwind/LSDA comparison of the
previously open watcher family, bound by complete compiled code and exact fields.

Test results: replay logs, four Rust controls, focused source mutations and
seven existing focused Python tests; final repository checks in `checks.txt`.

Runtime logs: offline harness/static parser logs only; target execution forbidden.
