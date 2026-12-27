# RE-008 #3926 · Which payload load belongs on each side of the colon?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs. Reference 8bf9867cbffe32a5f335b85e251438a00fc1a71a, inputs unchanged
from 3a2ab957b183a2955a8848616ff36a956d078d9c.

## Retained Rust and the fixed instruction gap

[Baseline](baseline.log) follows the complete 10,330-byte STT_FUNC retained
in [unequal.bin](../RE-008-i3926-mempool-event-reports/unequal.bin) at
file offset 1636. Starts come from that packet's records.json. Both tags
load the qword at +8 before escaping the key. Both carry the value in r14
to one unplaced decimal call at +0xcbc. The zero rel32 operands are unresolved.
The [later builds](../RE-008-i3926-pair23-B-error-dispatch/offline.log)
also share a call, at +0xd2d and +0xd25. Only their logged counts and sites
are reused. Their payload timing is unknown.

[New comparison](offline.log) tracks the enum pointer or loaded value into
RDI along every branch to the formatter, including successful growth.
Tag 40 keeps the pointer through the colon and loads directly into RDI.
Tag 41 carries the value through the key call in RBX. This changes the live
value across every prefix reserve in tag 40. Splitting only the call operand
cannot fix the retained build. The baseline agrees on load order for 16/32
static paths. There are four binary growth choices per direct arm.

## Independent call operands

Follow tag 0 through 0x262cf80 into Hardfork at 0x274b890. Its two literal
keys select map writers. Tag 43's n_bytes wrapper independently jumps to
the version writer. Use load order relative to the colon to select between
the two nested destinations. Encode destination minus direct call VA minus
five. The two direct call sites are given, their displacements withheld.

| Map key | Map load / colon | Direct tag | Direct load / colon | Predicted destination | Predicted and observed rel32 LE |
|---|---|---|---|---|---|
| round | 25b8d0c / 25b8cfe | 40 | 25fc422 / 25fc414 | 2e06970 | 42a58000 |
| version | 25a01aa / 25a01c1 | 41 | 25fc817 / 25fc88c | 25fba40 | 9ef1ffff |

Both fields agree, 8/8 operand bytes. A single shared destination can
explain at most one site. Swapping gives 0/2. The map version load follows
key escaping, earlier than the colon but later in the sequence than the
direct count load. Each map trace starts after the invalid-state guard and
covers 24 paths (comma omitted or written with or without growth, then three
binary growth choices). Calls clobber SysV volatile registers. Counts are
CFG possibilities, with no claim that every capacity sequence occurs.

The RPC control at 0x5a72eb0 repeats the ordering. Its round destination
agrees, but version and n_bytes reach 0x50fc010 while tag 41 calls
0x5a5d450. Six in-memory mutations fail provenance checks across both
writers, four changing +8 to +16 and two restoring RDI from R15 instead
of R14 after colon growth.

The [schema](../RE-001-node115-consensus-error-fields/diag.rs) suggests
Round versus usize. Version is u64 and shares the count writer.
serde_core-1.0.229/src/ser/impls.rs:28 forwards usize to serialize_u64.
serde_json-1.0.154/src/ser.rs:225-261 forwards newtypes and invokes value
serialization after beginning the value. Both paths are under
src/node-runtime/vendor. Load scheduling supports testing a separately
compiled Round implementation while keeping primitive count serialization.
It cannot establish nominal types, original crate boundaries or flags.

## Replay

From repository root with Python 3.12.14 and Capstone 5.0.7, using
`artifacts/node/115/hl-node` as data only.

```sh
set -eu
p=research/work-items/RE-008-i3926-compiled-25fbb90-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" baseline | cmp - "$p/baseline.log"
python3 -B "$p/check.py" | cmp - "$p/offline.log"
```

Static data proof only. No new Rust build, placement, fixed-byte credit,
panic or unwind comparison. Parent 0x25fbb90..0x25fe526 remains 10,646
bytes against 10,330 registered and 10,575 / 10,567 logged (316 / 71 / 79
short). Consensus identity remains false. No registry or gate changes.
