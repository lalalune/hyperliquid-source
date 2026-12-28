# RE-012 #3927 formatter table boundaries

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. No captured binary ran.

## Question and blocker

The [runtime vtable scan](../RE-012-node115-node-runtime-vtable-closure/)
placed two NodeError formatting functions in drop slots. The old parser
accepted a relocated method followed by the next table's zero drop pointer
and size as a header. That prevented the scan from recovering the actual
drop functions. [Six pairs](records.json) have this ambiguity. For every
pair the verifier decodes a separate RIP-relative load of each adjacent
base from its containing FDE and checks both methods. This includes the
alignment-one case at 0x64aaeb8. The same flanking-header test used by
foundation corrects all six. The [before and after scans](../RE-012-node115-node-runtime-vtable-closure/boundary.log)
retain the old classifications.

## Independent compiler results

| Table | Layout witness | Method | Drop |
| --- | --- | --- | --- |
| 0x63fbf50 | IndexedArtifactSerde expectation | 0x1500a40 | none |
| 0x63ff5d0 | SignedIndexedUpload expectation | 0x1585010 | none |
| 0x64332e0 | Reference to GossipStatus | 0x2c7c740 | none |
| 0x644efc0 | Hardfork | 0x2cd5190 | none |
| 0x64aad80 | Overflow | 0x56569c0 | none |
| 0x64aada0 | rustc-hex FromHexError | 0x5c4d9b0 | none |
| 0x64aaea0 | NodeError | 0x564a710 | 0x56309c0 |
| 0x64b83f8 | NodeError | 0x5a8a880 | 0x5a4b050 |

The [Rust probe](probe.rs) uses the [status layout](../RE-012-node115-local-status-round/),
[overflow type](../RE-012-i3927-node-runtime-first-party-logic-wave5/harness/dep/src/lib.rs),
[NodeError model](../RE-012-node115-gossip-error-ownership/error.rs) and two
[artifact descriptions](../RE-001-node115-foundation-node-artifacts-owner/review.tsv).
The one-method Expected trait models the observed formatting interface.
The type names and use of Debug for the formatters are inferences.
The compiler's status method loads the Hardfork table through its own
field at +59. The same edge is present in node #115.

The unlinked ThinLTO build uses 16 codegen units. An initial single
object build produced 21-byte artifact formatters and a 950-byte NodeError
formatter, against 25 and 1,610 bytes respectively. ThinLTO recovered
those sizes. With the allocator shim and external error type the drop
body was still 130 bytes. Retaining the three cleanup entrypoints from
the [release comparison](../RE-012-node115-node-error-release/probe.rs)
recovered 213 bytes for both instances. The shim declares allocation
interfaces only.

[Compiler sections](compiler.json) retain full unplaced function bytes,
field offsets, types, addends and table bytes. Four-byte PC-relative
fields are excluded only in function comparisons. [Results](records.json)
preserve all differences, decoded destinations, checked labels and the
three deallocation calls in each NodeError drop. Method-internal symbol
identities and exception records are not fully established. Each data
comparison uses all 32 on-disk bytes unchanged and separately requires
each RELATIVE addend to equal the corresponding method or drop start.
No function window or gate changes.

## Evidence

Change types: non-ui

Test results: Linux x86-64 on 64d7a717b9a with this change. Rust 1.95.0
and Capstone 5.0.7. Two compiler runs reproduced the packet. All 256
single-byte changes and 30 moved, omitted or substituted fields were
rejected. All 25 focused tests passed.

Proof of change: Eight disjoint tables add 256 raw-equal bytes.
Four addresses are reached by the 853 [audited bodies](../RE-012-i3927-relocation-audit/).
The remaining .data.rel.ro gaps fall from 17 to 13. Six tables hold
runtime functions counted by the vtable inventory. The populations overlap.

Runtime logs: [Offline compiler replay, controls and relocation audit](offline.log).

```sh
P=research/work-items/RE-012-i3927-formatter-boundaries
python3 -B "$P/verify.py"
python3 -B "$P/verify.py" --rebuild
python3 -B -m unittest tests.test_node_runtime_formatter_boundaries_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Only the optional compiler rebuild needs the rustc-hex 2.1.0 source
in the local Cargo cache. [witness.py](witness.py) checks the source hash
and uses no network or linker output.
