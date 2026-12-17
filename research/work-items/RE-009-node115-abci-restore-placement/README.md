# RE-009 / Issue #3923 · ABCI state read and unwind at 0x564a680

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `bead4f60e0581fde89b9a9755788054ed6a539f7` plus this change.
All addresses are ELF VAs. The question is whether rustc 1.95.0 can reproduce the
entire 101-byte restore wrapper and whether other sites predict its operands.

## Evidence

- Change types: non-ui
- Proof of change: The [original comparison](../RE-009-node115-abci-checkpoint-execution/compiled.json) records 103 bytes for the 1.95.0 Result probe and 101 bytes for 1.94.1. The [shared Rust model](../../../src/node115-abci/src/state/read.rs) uses a one-byte discriminant and an owned pointer. With [the compile-only loader](probe/src/main.rs) it reproduces `test al,1` at +17 instead of the longer `cmp rax,1`. Both 1.95.0 builds give the same entire STT_FUNC and RELA roles.
- Test results: [Offline log](offline.log) covers the two clean builds, crate and probe tests, four Python controls, and replay of the prior packet. The host LZ4 fixture is ignored by default. Repository verification and catalogue checks passed locally. The repository test run initially lacked the FDE index. Both closure tests passed after generating it. No full-suite or CI pass claimed.
- Runtime logs: [records.json](records.json) preserves all eight object relocations and differences between [source.bin](source.bin) and the target. [linked.bin](linked.bin) is the placement output. Only locally authored tests ran. Neither the probe's main function nor a captured executable ran.

## Placement

The unwind header and FDE `0x13673dc` bound `0x564a680..0x564a6e5`.
The [state read analysis](../RE-009-abci-state-read-115/README.md) records the return in RDX,
the unwind landing at `0x564a6ca` and the indirect error drop. The implementation
transfers the box on success and unwraps the error with the caller's location.
The original Rust types and validity of any other tag values remain unknown.

[verify.py](verify.py) predicts destinations before fetching the wrapper.
Each relocation uses the corresponding symbol, GOT slot or PLT entry plus the
object addend (-4) minus the field VA. All offsets are decimal.

| Fields | Kind | Independent input |
| --- | --- | --- |
| 8, 13 | PC32, PLT32 | Both `0x2ae4f04` and `0x2cdf000` load state.rs 102:40 and call `0x422e410` immediately afterward. |
| 38, 45, 68 | PC32, PC32, GOTPCREL | Diagnostic sequences at `0x5485e13` and `0x5486333` agree on the 43-byte unwrap literal, 8-byte error vtable and unwrap slot. |
| 52 | PC32 | Unique relocated `node/src/hl_node.rs` Location with line 346 and column 66, identified in the prior read analysis. |
| 91, 97 | PLT32, GOTPCREL | The same two diagnostic FDEs agree on unwind resume and cleanup panic destinations. |

The choice of peer error vtable and caller location is a placement hypothesis informed
by existing analysis. A control zeros the full held-out body in memory and still predicts
it. A changed peer displacement breaks agreement. Each wrong binding survives a
relocation mask and fails raw equality. Further controls cover opcode damage, addends,
missing and reordered relocations, and truncation.

Before placement 76/101 bytes match, including 69/69 outside RELA fields.
After placement 101/101 match without masks. This upgrades one existing window.
The original candidate stays in the registry for replay by the prior verifier.
The selected first-party ABCI catalogue has 1 raw and 138 normalized-only windows
at this revision. The 41 diagnostic FDEs do not define whole-component coverage.
The decoder, concrete error type, linked data, vtable methods and exception metadata
remain open. No gate changes. Next check the vote tracker pair at `0x27606d0` and
`0x2760bc0` against their shared tag and cleanup paths.

## Reproduction

From the repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33 for rebuild,
Capstone 5.0.7 for the previous packet, cached Cargo locks, rustc 1.95.0
(59807616e 2026-04-14). Only the standalone comparison probe uses edition 2021,
opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and anyhow 1.0.86.
The latter models an opaque diagnostic. The integrated crate retains its manifest.

```sh
p=research/work-items/RE-009-node115-abci-restore-placement
python3 -B "$p/rebuild.py"
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests/test_abci_restore_placement_115.py
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path "$p/probe/Cargo.toml"
python3 -B research/work-items/RE-009-node115-abci-checkpoint-execution/verify.py
make index fde-index
python3 -B -m unittest -v tests/test_abci_closure_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
