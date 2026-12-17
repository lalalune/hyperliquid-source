# RE-009 · Issue #3923 · State and checkpoint diagnostics

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `bc805d9bda3749798a9c7c445dcf4709c182616f` plus this change.
All addresses are ELF VAs. Can the three rejected message bindings and
their companion field formatters be placed without reading the functions
under test?

## Observations

The [earlier placement](../RE-009-i3923-abci-relocations/) rejected three
predictions for core::fmt::Arguments. Three independent 120-byte message
wrappers at 0x14ce760, 0x16e4190 and 0x4769f70 load GOT slot 0x64e0120
which resolves to 0x1688720. The alternative slot 0x64e0b10 leads to
0x1688780. The two bodies forward to the same formatting operation.
A symbol-name match alone picked the wrong copy.

At 0x22ed3dc the save function loads 0x5eadc8. At 0x22ed3eb it stores
0x23 in the following word. The [old probe](../RE-009-i3923-state-save-and-link/probe/src/main.rs)
used a padded 35-byte string. The [new Rust implementation](../../../src/node115-abci/src/state/diagnostic.rs)
uses a literal `format_args!("linked abci state")` with exactly 17 bytes.
The compiler emits 2 × 17 + 1 in the second word and a reference to
Arguments::fmt through the limited writer. This explains the value without
consuming any of the adjacent assertion. All three native save sites agree
on the message, encoded format template at 0x448ef9 and four field adapters.
The clock and label are supplied as strings in this local formatter.

## Placement

The [replay](rebuild.py) uses the roles and FDE starts from the
[diagnostic analysis](../RE-009-node115-abci-evm-filter-identity/).
Eight complete STT_FUNC sections compiled twice under Rust 2021 reproduce
the earlier unlinked candidates. The 14 outer functions use PC32 for the
inner reference or GOTPCREL for the message, PC32 for the writer table,
template and suffix, and GOTPCREL for core::fmt::write. The four inner
string adapters each have one GOTPCREL field for str Debug. Every field
occupies four zero bytes with addend −4. Placement writes destination
minus the field VA minus four. No mask remains.

The search excludes all 18 FDEs. The 79 matching siblings form six families
by their last four fields. The nearest sibling selects the writer family.
Each table has size 16, alignment 8 and write_str at 0x14cd3b0.
The three quoted String entries include the previously registered dependency
at 0x44dbc00. Text and String references follow address order within their
respective families. Integer, list and duration use the nearest complete
helper match. Duration also requires the referenced type literal. Helper
searches reuse the older paired and live objects and record 342 from the
[Wave 4 census](../RE-002-node115-thinlto-wave4-census/).

These local ordering hypotheses were developed with knowledge of the earlier
analysis. They do not establish original type names or a general linker rule.
The list adapter in the new probe still has a 514-byte inner helper against
205 bytes in the target. The duration probe produces the 575-byte variant.
Only their outer wrappers receive credit here. The underlying helper gaps,
complete writer implementations, logging backend, caller identity, exception
metadata and whole-component denominator remain open.

## Evidence

- Change types: non-ui
- Proof of change: [Records](records.json) preserve source symbols, RELAs, raw difference offsets, helper candidates, sibling addresses and warning references. [Object bodies](source.bin) and [placed bodies](linked.bin) take 18 existing disjoint windows from 1,480 to 1,758 equal bytes. On this base the registry moves from 40 to 58 raw-equal windows out of 143. All prior candidates remain available. No gate change.
- Test results: [Offline log](offline.log) includes two builds, 145 integrated Rust tests passed with one ignored host LZ4 fixture, 17 isolated Python tests, historical replay and catalogue checks. An initial combined Python invocation collided on two older modules named rebuild. Isolated runs passed. The repository-wide suite was still running at capture.
- Runtime logs: [Offline checks](offline.log) include the digest and comparison. [Controls](../../../tests/test_abci_diagnostic_placement_115.py) zero all held-out functions, corrupt every displacement and each opcode at entry, and reject the alternative GOT slot and incorrect length. Only local tests ran. Neither capture nor probe was executed.

Run at repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e 2026-04-14). The locked probe uses tikv-jemallocator 0.6.0,
opt-level 3, ThinLTO, one codegen unit and checked overflow. Library tests
use the integrated manifest.

```sh
p=research/work-items/RE-009-node115-abci-diagnostic-placement
python3 -B "$p/rebuild.py" --rebuild
python3 -B "$p/rebuild.py"
for s in diagnostic_placement closure visitor_placement batch_placement i3923_relocations
do
  python3 -B -m unittest -v tests/test_abci_${s}_115.py
done
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
python3 -B research/work-items/RE-009-i3923-abci-relocations/rebuild.py --check
python3 -B research/work-items/RE-009-node115-abci-checkpoint-execution/verify.py
make reproduce
make verify test catalogue-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
