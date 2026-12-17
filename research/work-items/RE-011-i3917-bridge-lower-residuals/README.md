# RE-011 · #3917 · Lower-address bridge residuals

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet addresses the [residual ledger](../RE-001-node115-fde-residual-ledger/residual.tsv)
rows inferred as first-party bridge from their neighbours, restricted to
starts below 0x3000000. All eight extents agree with decoded .eh_frame.
Only one has direct bridge evidence here. The other seven have concrete
uses elsewhere. No new window, removal, reassignment or gate change.

| Inferred use | FDE starts | Bytes |
| --- | --- | ---: |
| VaultRelationship visitors | 0x2862730, 0x2863220, 0x2863d20, 0x2863eb0, 0x2863fa0 | 6,782 |
| Bridge EthEventId buffer writer | 0x291f850 | 1,106 |
| EVM JSON receipt field and optional quantity | 0x29a0440, 0x29a0530 | 559 |

## Observations

Three vault rows already have vaults registrations. Of the two open rows,
0x2863220 and 0x2863eb0 receive the object and sequence branches of the
same JSON structure reader at 0x1ed3f10. Both call 0x2867730, which
references VaultRelationship and childAddresses. The sequence reader
and 0x2863d20 share a zero-sized visitor vtable at 0x643bb58.
Its RELATIVE method at +24 points to 0x292dd30, which supplies the
40-byte description "adjacently tagged enum VaultRelationship".
The other three visitors reference the enum name directly.

The [receipt path](../RE-011-evm-receipt-selection-115/blob-gas-price/)
passes blobGasPrice to 0x2596350. Its tail jump at 0x25963d1 leads
to 0x29a0440, with null and a lowercase 0x formatter.
The [eth_call path](../RE-011-eth-call-path-115/) includes 0x29a0530.
Three calls from the gasPrice reader and four from the blobBaseFee
reader reach it. Its non-null branch calls 0x29ffb40, whose visitor
vtable at 0x6440ec8 resolves to the 8-byte hex string description.
Field names identify the callers. No individual field assignment is
assumed for the seven calls.

The remaining row reaches the [positive comparison](../RE-011-i3917-bridge-event-id-buffer/)
from two deposit vote writers and another caller. Its 994 fixed bytes and
28 verified RELA fields count once. There is no placed operand credit.

## Limits

Consumer evidence invalidates ownership based on neighbours alone.
It cannot exclude all shared uses or prove a unique source module.
Four rows with non-bridge witnesses were still uncompared at inspection.
The historical 8,447 bytes do not measure other bridge FDEs, their shared
helpers, data or unwind equivalence. The upper half is outside this packet.

## Evidence

Change types: non-ui

Test results: Linux x86-64, source comparison commit 77b2aeac6c and this
packet. The verifier runs the positive packet's two clean builds on Rust
1.95.0. The probe and bridge tests exercise the positive case.

Proof of change: Reproduce with the commands below. The checker decodes
from FDE starts and resolves both vtables through .rela.dyn. It rejects
31 changed instruction destinations, 13 altered literals and two swapped
visitor methods independently of the 38 positive packet controls.

Runtime logs: [offline.log](offline.log) includes the static witnesses,
compiler output, controls and tests. The captured node was never run.

```sh
python3 research/work-items/RE-011-i3917-bridge-lower-residuals/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-011-i3917-bridge-event-id-buffer/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
