# RE-009 / Issue #3923 · Named ABCI checkpoint framing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `2bac554d4` plus this change. Addresses are ELF virtual addresses.
The question is how the four state.rs wrappers initialize the writer and which
bytes surround the values supplied by the child codecs.

## Observations

The [instruction replay](verify.py) checks the sequence of three eight-byte
stores, pointer formation, two option stores and the register arguments up to
each call. [Records](records.json) pin the complete FDEs.

| Wrapper | Vector at RSP + | Serializer at RSP + | Call | Destination |
| --- | --- | --- | --- | --- |
| 0x26a2810 | 0x78 | 0x10 | 0x26a28a0 | 0x22ebdc0 |
| 0x4e4af80 | 0x78 | 0x10 | 0x4e4b010 | 0x5480950 |
| 0x4e4b3f0 | 0x78 | 0x10 | 0x4e4b480 | 0x5481900 |
| 0x4e4b860 | 0x70 | 0 | 0x4e4b8de | 0x5480950 |

The vector starts with words 0, 1, 0. RDX points to a separate object holding
the vector address followed by bytes 00 04 00 01 00. Every destination tests
[RDX + 11] against zero at entry + 0x1e. That byte is 1. This supersedes the
16 MiB + 1 KiB capacity interpretation in the historical closure record.
The [four compiler probes](../../RE-009-node115-storage-abci-logic-wave3-byte-matches/)
also use an initially empty vector.

The compact and expanded writers at 0x5480950 and 0x5481900 pass 1, 59
and 17 to the map helper at 0x57ce100 on their named paths. The
[field replay](../../RE-009-node115-checkpoint-to-root-slots/) checks
606 instruction locations including shared key helpers, the empty array
requested for aux, and the compact capture pointer order.
The marker helper at 0x57d0b20 combines the low bits for fixmap, fixarray
and fixstr. Map16 uses a rotated word at 0x57ce275, and the string helper at
0x57cf860 selects str8 for keys of length 32 through 255. The widest key here
is 51 bytes.

## Inference and limits

The [Rust encoder](../../../../src/node115-abci/src/state/named_checkpoint.rs)
uses the selected named path, with stable options and successful buffer growth.
It delegates 74 child values in order. The two msc keys occupy different scopes.
The [fixture](index-values.rmp) substitutes a unique positive fixint for
each child using its capture pointer index. It tests framing only. It is
synthetic and cannot be loaded as a real checkpoint. The writer reached at
0x22ebdc0 is checked only through its initial mode test. Unresolved work
includes its child schema, other option bytes, individual value codecs, error
representations, and comparison to a real checkpoint and its root. No new
registry window, normalization mask, denominator or gate change.

## Evidence

- Change types: non-ui
- Proof of change: The old test asserted capacity 16,778,240. The new one checks zero capacity and separate options. Independent Rust output must match all 1,234 fixture bytes. The error test stops at each possible child, including the first after aux.
- Test results: [Offline log](offline.log) covers the four caller probes, Rust tests, Python replay and controls. The 4,362 compiled bytes have 3,738 equal before relocation and zero differences outside the original fields. No raw-equal claim for those wrappers.
- Runtime logs: [Static checks](offline.log) and [input hashes](records.json). Only local tests ran. No captured program or comparison probe ran.

From repository root with Python 3.12, Capstone 5.0.7, rustc 1.95.0
(59807616e 2026-04-14) and the cached Cargo sources. The wrapper probes use
edition 2021, opt-level 3, checked overflow, ThinLTO and tikv-jemallocator
0.6.0. The integrated library tests retain the crate manifest.

```sh
p=research/work-items/RE-009-node115-abci-closure/named-checkpoint
python3 -B research/work-items/RE-009-node115-storage-abci-logic-wave3-byte-matches/verify.py --rebuild --self-test
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests/test_abci_named_checkpoint_115.py tests/test_abci_closure_115.py
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
