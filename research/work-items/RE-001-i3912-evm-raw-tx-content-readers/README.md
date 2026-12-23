# RE-001 / #3912: the two buffered-content readers of `EvmRawTxAction`, `0x3a14ee0` and `0x399b640`
- Component ID: `action-wire`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (bodies, frames, referents); inference (Rust names)
- Scope: two instances of `ContentDeserializer<E>::deserialize_struct` for the serde-derived `EvmRawTxAction { data }`. No progress gate.
## Result
| Function | Error type | Size | Raw-equal | Relocated fields |
| --- | --- | ---: | ---: | ---: |
| `0x3a14ee0..0x3a15a5d` | `rmp_serde::decode::Error` | 2,941 | 2,692 | 68 |
| `0x399b640..0x399bf06` | `serde_json::Error` | 2,246 | 2,025 | 62 |

Every byte outside the relocated fields is equal; CIE, CFI and LSDA agree. Both are called from the MessagePack and JSON readers of `Action`.
## What it shows
`data` has exactly one newtype layer around the byte-string reader. For a sequence and for a map, each reader tests
the content for tag 19 (`Newtype`) one time and calls the visitor `0x3b54430` / `0x3b54b10` for either outcome: four call sites. The model of
RE-001-i3912-evm-bytes-content-reader had two layers, `Unvalidated<EvmBytes>`; its readers are 2,748 and 2,081 bytes, with the content test
in an outlined `deserialize_newtype_struct`. `field.patch` removes the outer layer; nothing else changes.
The bytes do not say whether that single layer is `Unvalidated<_>` over a plain byte type or a named newtype like `EvmBytes`; both are the
same code. `src/node115-alt-trading-action-deserialize` declares `Unvalidated<EvmBytes>`, which needs a look against this. It was not changed.
## Reproduce
From the repository root, rustc and cargo 1.95.0, offline, no target code executed:
```
bash research/work-items/RE-001-i3912-evm-raw-tx-content-readers/build.sh work/evm-raw-1    # about a minute
python3 -B research/work-items/RE-001-i3912-evm-raw-tx-content-readers/check.py --build work/evm-raw-1
python3 -B research/work-items/RE-001-i3912-evm-raw-tx-content-readers/check.py
```
Two fresh builds in different directories gave the same `census.json` and `bodies.bin`. `offline.log` is the output of the last command.
The unit count (8) is a build choice. With legacy symbol names, `0x399b640` also matched at 2 and 4 units and `0x3a14ee0` did not.
## Checks
- Positive: whole FDE, CIE, CFI and LSDA equality; every relocated field resolved; the visitor is called at four places in each body.
- Corruption: a changed opcode byte and a changed LSDA byte are rejected.
## Gaps
- The MessagePack visitor `0x3b54430` (1,760 bytes) is 1,737 bytes in this eight-unit build. The packet named above matches it at four units.
  No single build has both. All other callees that the build contains are equal outside relocations.
- The harness uses serde_json 1.0.157, taken over from that packet. The node's version was not checked here.
