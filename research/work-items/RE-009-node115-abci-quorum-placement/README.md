# RE-009 · Issue #3923 · QuorumStatus variant identifiers

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `84eb8aee542442f212baa23f088f3135a01345e5` plus this change.
Can one live build reproduce both members of all three visitor pairs and
agree with the earlier held-out placement? Addresses below are ELF VAs.

## Observations

| Byte visitor | String visitor | Ordered table | Error helper |
| --- | --- | --- | --- |
| 0x2885cf0 | 0x2885db0 | 0x643fd68 | 0x17fbba0 |
| 0x3668d70 | 0x3668e30 | 0x64689d8 | 0x2f7fef0 |
| 0x535a830 | 0x535a8f0 | 0x64a7ac8 | 0x47d2d80 |

At 0x2885cfa and 0x2885db0 length must equal one. On Q the visitors
store 0x0009 and on N they store 0x0109. The byte visitor compares N
first. Both failure paths pass two strings in Q, N order. The byte
visitor calls String::from_utf8_lossy via 0x64df640 before the error
helper and frees an owned allocation via 0x64df4a0 on return or unwind.
The [integrated API](../../../src/node115-abci/src/hash_signature_tracker/quorum_tag.rs)
lets the caller construct the error while the converted text is live.

The [replay](rebuild.py) extracts both whole STT_FUNC sections from
EnumFam67 of the [locked census](../RE-001-node115-first-party-serde-thinlto-census/harness/).
It checks the previous [string](../RE-001-node115-first-party-byte-census/census.json)
and [byte](../RE-001-node115-first-party-serde-thinlto-census/census.json)
objects including relocation kinds and offsets. The [existing placement](../RE-009-i3923-abci-relocations/)
predicts each table by ordered strings and region and each call by non-ABCI
witnesses. All 24 PC32, PLT32 and GOTPCREL fields are four bytes with
addend −4. The destination minus the field VA minus four reproduces the
[placed stream](../RE-009-i3923-abci-relocations/placed.bin). No masks remain.

## Evidence

- Change types: non-ui
- Proof of change: Six existing comparisons now use that stream and retain the original candidates. [Records](records.json) give the FDEs, success stores, raw differences, placement rules and offsets. The six improve from 657 to 753 equal bytes and raise the selected ABCI count from 58 to 64 raw-equal windows out of 143. The historical checkpoint snapshot still replays the prior candidates.
- Test results: [Offline log](offline.log) covers 152 integrated Rust tests passed, one ignored host LZ4 fixture, the live build, prior comparisons and [negative controls](../../../tests/test_abci_quorum_placement_115.py). These swap variant pointers, corrupt tag stores, omit RELAs and shift all 24 destinations. [Rust tests](../../../src/node115-abci/tests/quorum_tag.rs) cover all single bytes, empty and multi-byte names and malformed UTF-8.
- Runtime logs: [Compilation and test output](offline.log). Only local tests ran. No capture or probe execution and no hosted or repository-wide pass claimed.

## Limits and reproduction

The tag names and result interpretation follow the observed table and
compiled visitor. The low byte 9 is specific to this result layout. The
integrated Rust API models the identifier logic. Its ABI is not the measured
Serde instantiation. The census uses unit variants to expose the identifier
visitor and makes no claim about the digest payload. A smaller standalone
probe with an addressable unknown_variant helper gave 184 bytes for the
byte visitor (SHA-256 `59a97a5e71e8a0f944d64a66e83050b7ef51bb05c79eb104df9011286b147552`).
It failed the 187-byte extent and receives no credit. Payload decoding,
error internals, exception metadata and component identity remain open.

Run from repository root with Python 3.12.3, Capstone 5.0.7 and the cached
census lock. The comparison uses rustc 1.95.0 (59807616e 2026-04-14), edition
2021, opt-level 3, ThinLTO, checked overflow and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-009-node115-abci-quorum-placement
python3 -B "$p/rebuild.py" --rebuild
python3 -B "$p/rebuild.py"
python3 -B research/work-items/RE-009-node115-abci-checkpoint-execution/verify.py
python3 -B -m unittest -v tests/test_abci_quorum_placement_115.py
python3 -B -m unittest -v tests/test_abci_i3923_relocations_115.py
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
