# RE-009 / Issue #3923 · ABCI expected-type diagnostics

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c8085f349aeb33384205e96d64a4bd25cacbda76` plus the preceding restore
placement and this change. All addresses are ELF VAs. The question is whether
the 36 existing ABCI visitor windows can be placed from the string pool alone
given their previously identified names and FDE starts.

## Evidence

- Change types: non-ui
- Proof of change: [Fourteen Rust Display methods](../../../src/node115-abci/src/state/expected.rs) pass the expected type name to the formatter. [Two clean builds](offline.log) agree on the complete methods and relocations. The [comparison](records.json) goes from 757 to 900 equal bytes over 36 complete 25-byte windows. All 36 match raw after placement. Each prior normalized candidate remains available for replay.
- Test results: The Rust tests check plural names and writer failure. Ten focused Python tests passed, including bad source, truncation, missing or surplus pool entries, prefix collisions and all 12 wrong-copy controls. The original checkpoint packet reproduces its five tables. No full-suite or CI result claimed.
- Runtime logs: [Offline commands and output](offline.log), [unplaced compiler bytes](source.bin), [placed output](linked.bin) and [raw differences](records.json). Only authored tests ran. The analysis uses static node bytes.

## Placement and scope

The [first census](../RE-001-node115-first-party-byte-census/census.json) and
[debug census](../RE-001-node115-first-party-debug-wave1-census/census.json)
supply the existing name-to-function groupings. The probe holds a trait object
for each marker. The formatter loads the writer and vtable through RSI, loads
the method at +24, forms the string pointer at +11, places its length in EDX
and tail jumps. [rebuild.py](rebuild.py) reads each complete STT_FUNC, checks
the string against the relocated symbol and extracts the actual RELA entry.
Both 32-byte policy strings share one object section and have distinct symbols.

[verify.py](verify.py) takes only the compiler output, named groups and .rodata
into the placement step. It discards longer arity messages ending in
` with N element(s)` and the plural LtHashes prefix collision. Ten strings then
have a unique address for 24 bodies. For QuorumStatus, HashHardQuorum,
HashSignatureTracker and HardforkHashTracker, each has three copies. Assigning
ascending string VAs to ascending function VAs predicts all 12. This is a local
ordering inference developed after inspecting the target, with no arbitrary
per-function address overrides. It is not a general linker rule. Swapping
copies preserves the text and passes a mask but changes the raw comparison.

The sole R_X86_64_PC32 field is at +14, with addend -4. Its assigned value is
the predicted string address minus the function start minus 18. The comparator
checks the entire .eh_frame range and matching header entry for every method.
No masks remain. This replaces candidates in place and leaves the original
scope and component gates unchanged. The visitor types, field decoding, vtable
implementations, full data placement and whole-module denominator remain open.
The next question is how the Q/N visitor error paths select their vtables.

## Reproduction

Linux x86-64, Python 3.12.3, pyelftools 0.33 for rebuild, Capstone 5.0.7
for the prior packet, cached Cargo locks. Probe flags are Rust 1.95.0
(59807616e 2026-04-14), edition 2021, opt-level 3, ThinLTO, checked
overflow and tikv-jemallocator 0.6.0. Run from repository root.

```sh
q=research/work-items/RE-009-node115-abci-visitor-placement
python3 -B "$q/rebuild.py"
python3 -B "$q/verify.py"
make index fde-index
python3 -B -m unittest -v tests/test_abci_{visitor_placement,restore_placement,closure}_115.py
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path "$q/probe/Cargo.toml"
python3 -B research/work-items/RE-009-node115-abci-checkpoint-execution/verify.py
(cd "$q" && sha256sum -c MANIFEST.sha256)
```
