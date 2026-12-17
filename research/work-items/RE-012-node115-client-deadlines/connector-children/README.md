# RE-012 #3911 | Connector result calls and unwind destinations

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base d13511cf7a8b2f5be8fca77b4e7efb3173f20d24. Same probe and
net-utils inputs as [the connector builds](../connector-resume/README.md).
All addresses are ELF VAs. Static analysis only.

## Evidence

- Change types: non-ui
- Test results: Two saved Rust 1.95.0 ThinLTO builds agree on all results. Python 3.12.3 and Capstone 5.0.7. Three complete STT_FUNC/FDE code pairs, each uniquely placed among equal-size text FDEs. All 17 relocation perturbations and 430 byte mutations rejected.
- Proof of change: [Results](results.json) include 44 exception call-site rows, raw source and target FDEs, all text trials and the getter mismatches. [Placed text](placed.hex) uses decoded byte offsets.
- Runtime logs: [Offline replay](offline.log). No captured execution.

## Reproduce

Run the [two locked Cargo builds](../connector-resume/README.md#reproduce)
from the repository root, then run

```bash
q=research/work-items/RE-012-node115-client-deadlines/connector-children
python3 -B "$q/replay.py" work/i3911obj work/i3911second > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Resolve each call relocation in the rebuilt connector to its defining section
or full external symbol. Reuse the [fixed layout](../../RE-012-node115-tcp-client/records.json)
and verify slots and destinations again. No code masks.

| Caller | Inferred outcome | Callee | Raw | Placed | Offset |
|---|---|---|---|---|---|
| 0x5ab4123 | I/O error conversion | 0x4ece740 | 80 | 100/100 | 0 |
| 0x5ab415f | IPv4 family diagnostic | 0x4ece1f0 | 45 | 51/51 | 100 |
| 0x5ab41c4 via 0x64e7540 | stream construction | 0x4784d00 | 243 | 279/279 | 151 |

Upgrade existing node115-tcp-client-4ece1f0 as vendored-crates and
node115-fp-tcp-4784d00 as transport. The I/O conversion already has
an exact dependency registration. No duplicate credit.

The object .eh_frame relocations select the exception sections.
All 284 bytes across three sections match without relocation or masking.
Reject each single-byte low-bit mutation. Decode the ULEB call-site
rows as start, length, landing offset and action. Check instruction
boundaries. At 0x4784d1c, 0x4784d30, 0x4784d41 and 0x4784d55 the
four getter calls unwind respectively to 0x4784dfe, 0x4784def,
0x4784de0 and 0x4784dd1. These enter progressively longer cleanup
chains for the socket and previously acquired counter handles.

## Limits

FDE placement assumes the target CIE and LSDA addresses and recomputes
their relative fields and the initial PC. Three of four full records
match. Constructor FDE length differs (72 source, 68 target), with
additional trailing zeros. No truncation. CIE identity, personality and
action semantics remain open. The probe lacks tcp-reports. Its traffic
and compression getters have unequal extents despite matching constructor
code. Next compare the reporting-enabled registry bodies at those edges.
No full gate change.
