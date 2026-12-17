# RE-001 / #11387 / #3929: revm-inspector code anchors and candidate locks

Component: foundation / HyperEVM dependency provenance. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`. Public block-importer
submodule: `703f10ed0d49193161a53be7e34086c2117858e8` (unchanged).
Authored analysis code and documentation: MIT. No upstream source copied.

## Result

**Compiled revm-inspector location references are established; its exact release
and features remain unknown.** The earlier dependency survey counted twelve LEA
byte patterns. This packet validates all twelve at instruction boundaries by
linearly decoding their seven containing FDE ranges, then follows bounded
straight-line/direct-jump paths to the next call and resolves its ELF relocation.
It supplies actual instruction bytes, location records, relocation bytes, FDE
hashes, and the four resolved call targets. This is a code anchor for release
comparison, not a matched source implementation or seven wholly owned functions.

| Source coordinate | Code sites (ELF VA) | First call target via relocated slot |
| --- | --- | --- |
| handler.rs:190:30 | 0x22d905c, 0x432877b | 0x1680e60 via 0x64df730 |
| handler.rs:206:17 | 0x22d95e5, 0x4328849, 0x43433a9 | 0x1680e80 via 0x64df6b8 |
| handler.rs:212:17 | 0x22d94dc, 0x4328839, 0x43433b9 | 0x1680e80 via 0x64df6b8 |
| handler.rs:296:51 | 0x432906f, 0x5adf86f | 0x1680c10 via 0x64df830 |
| traits.rs:121:56 | 0x2985bdd, 0x4328812 | 0x16817e0 via 0x64df570 |

Ten relocation-backed Location records carry those five distinct coordinates.
All call slots above use `R_X86_64_RELATIVE` (8). No symbol names are inferred
from objdump's nearest exported symbol labels. The replay records the complete
FDE extents and their hashes, but saves only compact relevant code traces.
It does not assert CFG reachability from an externally callable entry.

## Distributed source/version evidence

A focused search of Cargo.lock files under `research`, `src`, and `upstream`
finds 26 records and four revm-inspector versions. `measurements.json` preserves
each lock path/hash, package version/checksum, and all direct dependency names
with their resolved version/checksum candidates. These are **candidate build
locks**, not the private node's lock or proof of target feature activation.

| revm-inspector candidate | Representative distributed lock | Selected dependency versions in that lock |
| --- | --- | --- |
| 1.0.0-alpha.7 | upstream/block-importer/Cargo.lock | context 1.0.0-alpha.6; handler 1.0.0-alpha.7; interpreter 16.0.0-alpha.7 |
| 21.0.3 | research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock | context 18.0.3; handler 20.0.3; interpreter 37.0.3 |
| 41.0.0 | research/work-items/RE-002-node115-rust-vendor-wave5-census/w5_evm_alloy_revm41/Cargo.lock | context, handler, interpreter 41.0.0 |
| 43.0.3 | research/work-items/RE-002-node115-zforks-wave4-byte-matches/w4_math_serde_rpc/Cargo.lock | context 43.0.3; handler 43.0.3; interpreter 43.0.2 |

The candidate set is not a proven version interval. The block-importer is a
separate public program; its lock does not establish the node's dependencies.
Research license inventories naming 41.0.0 likewise cannot promote it to an
exact target pin. No version is embedded in either target source-path spelling.

**Precise blocker:** the assigned checkout contains no source at the expected
`revm-inspector[/|-VERSION/]Cargo.toml` or `src/{handler,traits}.rs` crate paths,
including ignored files. The exact search is retained in measurements. This is
not an exhaustive claim about arbitrarily renamed files. Source outside the
assigned checkout and downloads are outside this assignment's authorization.
Without licensed candidate release sources and adjacent-release discrimination,
none of the four versions can be selected from these observations. No package
installation, network source lookup, or inferred-source copying was performed.

Next bounded question: with candidate sources supplied inside the checkout,
compare the five coordinates, then rebuild a distinguishing handler/traits body
with real dependencies and adjacent-release controls. Start with the 446-byte
FDE at 0x22d8eb0 and 341-byte FDE at 0x22d94a0; the two 428-byte extents at
0x4328f00 and 0x5adf700 also carry handler.rs:296:51. Their ownership is not yet
established beyond the location references.

## Replay and checks

From repository root, offline, with Python 3.12.3, Capstone 5.0.7 and pyelftools
0.33 (versions recorded by the replay):

```sh
python3 -B research/work-items/RE-001-i11387-r6w18-revm-inspector-code-anchors/replay.py
```

Default mode recomputes and compares both committed measurements and raw traces;
`--write` regenerates them. It checks the target digest first, decodes FDEs using
hash-recorded repository helpers, scans the whole `.text` for selected RIP-relative
LEAs, rejects off-boundary patterns, and follows at most 40 instructions to the
first call (unconditional immediate jumps only). No skipdata, rebasing, operand
normalization, compilation, or captured-binary execution. Mutation sanity checks
detect a truncated target digest, a changed LEA displacement, and a changed
location length; these are not behavior tests or full replay corruption tests.

Baseline `make doctor` and `make verify` passed; `make reproduce` passed for both
retained inventories. Doctor reports Ghidra and rustc 1.94.1 unavailable; rustc
1.95.0 is available. Neither missing tool blocks this static Python analysis.
Full suite/catalogue checking is assigned to the coordinator. The failed initial
attempt to read a nonexistent dependency-survey `replay.py` was corrected to
`survey.py`; it produced no evidence or changes. Final check output is in
`checks.txt`; verbose baseline logs remain in ignored `work/w18-*.log`.

## Limits

Zero rebuilt/matched source functions, zero new byte-coverage credit, no target
feature inference, no full dependency graph, and no progress-gate changes.
The 12-site denominator covers only the specified LEA encoding scan, not all
possible references. Linear FDE decoding validates boundaries for these traces;
it does not prove all decoded bytes reachable or establish whole-function scope.
Call targets are statically resolved but their complete behavior/helper closure
is not reconstructed here. The prior zero matched-function audit entry remains
valid. Exact release identity and issue #11387 completion remain open.
