# RE-007 · Position margin summary in node #115

Issue #3916, component `risk`, based on `d36e30b196c7fbe4ba687334111182e15c03451b`.
Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The available-margin call at ELF VA `0x3beb901` uses slot `0x64e95d8`.
Its destination occupies the complete FDE `0x448b800..0x448b967`, file
offset `0x448a800`. Price sign and signed multiplication overflow both
branch to `0x448b928` before dispatch. The jump table at `0x7cf4cc`
has five signed offsets relative to the table base.

| Index | Destination | Required margin |
| --- | --- | --- |
| 0 | 0x448b8b0 | zero, retained from the dispatch index |
| 1 | 0x448b847 | unsigned magnitude divided by position leverage |
| 2 | 0x448b890 | resolve table, then maintenance |
| 3 | 0x448b8df | resolve table, then backstop |
| 4 | 0x448b868 | divide by the smaller of leverage and the byte cap |

Mode word 1 selects the isolated path. At `0x448b8bc` the signed
product is added to the balance. Overflow reports kind zero and retains
the saturated result. Stores at `0x448b8c7` and `0x448b8cb` write
the balance and requirement at +32 and +40. Both paths then write
three common words at +8, +16 and +24 followed by the tag at +0.

## Reconstruction and limits

[The Rust implementation](../../../src/clearinghouse/src/position_summary.rs)
uses the existing borrowed resolver and margin requirement enum. The
five-mode model in [the earlier packet](../RE-007-node115-clearinghouse-margin-user-state/)
provided field meanings. The nonzero leverage types are valid-input
assumptions inferred from unchecked divisions. The packed detail type is
a layout choice for this compiler. Neither original Rust type names nor
packing attributes are established. Tests construct local objects only.

An initial flat enum implementation with a word mode produced 405 bytes.
Grouping the two isolated words separately and reporting before saturation
gives 359. Of one complete FDE, zero are raw-equal, one is relocation-qualified,
zero have unequal extents. 326/359 bytes agree raw and 323/323 agree outside
the nine four-byte fields. All addends are -4. PC32 offsets 58, 299 and
332 select the jump table, position.rs 204:57 and impl_ntl.rs 70:1.
GOTPCREL offsets 160, 172, 239, 251, 305 and 347 select the resolver,
maintenance, resolver, backstop, unwrap failure and report. [records.json](records.json)
lists slots, linked addresses, hashes and raw differences. The verifier
also resolves all five rebuilt table relocations against the linked entries.

Only the caller is credited. The report uses local stderr, and the two
tier calculations use equivalent container queries for valid sorted tables.
Their bodies, the logging backend, data placement, unwind metadata identity
and full risk identity remain open. Next compare the inclusive range helper
at `0x3cd80d0` shared by maintenance and backstop.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3,
GNU binutils 2.42. Two builds, five focused Python tests and 26 Rust tests
passed. The wider suite reported a separate source license audit error on
governance-codec proposal.rs include_str! calls.

Proof of change: the registry previously lacked this FDE. Rebuild and compare
with the commands below. The probe compiles the four repository modules as
a library. [source.hex](source.hex) contains only the rebuilt function.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
cover the offline comparison, short source, changed mode, redirected resolver,
missing relocation and swapped dispatch controls. No captured program was run.

```sh
S=research/work-items/RE-007-node115-position-summary
objdump -d -Mintel --start-address=0x448b800 --stop-address=0x448b967 artifacts/node/115/hl-node
python3 "$S/verify.py"
python3 -m unittest tests.test_risk_closure_115 tests.test_clearinghouse_margin_user_state_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$S" && sha256sum -c MANIFEST.sha256)
```
