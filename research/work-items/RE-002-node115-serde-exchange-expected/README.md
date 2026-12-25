# RE-002 · Exchange byte-reader diagnostics

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Addresses are ELF VAs, ends exclusive.

## Finding

Both 15,510-byte Exchange parents at `0x185f330` and `0x2fe66b0` dispatch
59 ordered sequence fields. Five primitive readers per side have no
Expected diagnostic in this path. In the other 108 paths the direct
byte visitor or its immediate child addresses a 32-byte zero-sized
Expected table. Following its dynamic RELATIVE relocation at +24 reaches
a 25-byte formatter. The formatter materializes the literal address
with a PC32 reference and passes its length as a separate immediate.

The earlier decoder uses "a map" for L1Map. Four fields in each parent
prove that prefix too short. The complete message in both target
copies is "a map or a sequence of tuples" (29 bytes).

| Zero-based field | Field name | Lower table | Upper table |
|---:|---|---|---|
| 19 | user_to_display_name | 0x64381d8 | 0x6466b40 |
| 21 | user_to_scheduled_cancel | 0x64390d8 | 0x6465dc0 |
| 34 | user_to_evm_state | 0x6439278 | 0x6467180 |
| 49 | user_to_evm_to_l1_wei_remaining | 0x6437ef8 | 0x6465800 |

Their two shared formatters are at `0x2772ff0` and `0x36cce90`.
Their strings are at `0x5f7437` and `0x79dccb`. [build.sh](build.sh)
replaces one string in a private copy of the typed L1Map visitor.
The pinned original remains a negative control. Its immediate at +19
is wrong in all eight paths, including after excluding the displacement.
The other 100 messages, caller object bytes and element-reader object
bytes remain unchanged. This evidence concerns invalid byte input.
It does not establish a general map decoding policy.

## Comparison and limits

[rebuild.py](rebuild.py) walks the two parent fields in parallel with
the compiler symbol references. It checks whole symbols against the
matching FDE ranges and records each VA once. The source bytes are
in [bodies.bin](bodies.bin), indexed by [records.json](records.json).

| Role | Distinct FDEs | Raw equal | All outside link fields | Equal after placement |
|---|---:|---:|---:|---:|
| SeqDeserializer seed | 80 | 12,190 | 12,130 | 13,138 |
| Byte visitor or Deserialize | 84 | 8,740 | 8,654 | 10,334 |
| rmp-serde Error::custom | 2 | 276 | 276 | 308 |
| Expected display | 2 | 32 | 32 | 32 |
| Expected formatter | 64 | 1,344 | 1,344 | 1,600 |
| Total | 232 | 22,582 | 22,436 | 25,412 |

Only the two 16-byte Expected display functions agree as raw objects.
All 744 fields are PC-relative four-byte compiler relocations with
addend −4 (kinds 2, 4 and 9). The placement comparison uses every
byte after assigning destinations. The 76 inner calls, 84 table
pointers and 64 literal destinations are calibrated from each target
edge, with independent callee, table or literal checks. The remaining
520 fields use shared target-specific role addresses. GOT slots are
verified through dynamic relocations or the memcpy import. This is
conditional linkage, not a reconstruction of linker order. The source
path in the overflow location differs. Both records identify
serde_core src/de/value.rs line 1096 column 17. Vtable pointers are
checked through ELF relocations, with no captured process execution.

The 84 distinct tables lead to 64 formatters and 41 literal addresses.
Folding and generic bodies prevent inferring a unique application type
from one such path. The placement result excludes the two parents,
which still differ in 24 default-store bytes each, as well as indirect
helper bodies, data layout and whole-image equivalence. All 232 FDE
starts already occur in the catalogue at `098867a48bfa57b667068bc478dafc6abb3540e8`.
No new registration is requested.

## Replay

Use the [byte visitor](../RE-002-node115-serde-exchange-byte-visitor/)
and [sequence children](../RE-002-node115-serde-exchange-sequence-children/)
packets, Rust 1.95.0, the same pinned dependency tree, GNU c++filt
and Python 3 with Capstone 5.0.7. Run from the repository root with
fresh output paths. Repeat with another pair of fresh paths. Both
roots produced identical [logs](offline.log) and records. Controls
cover the eight old lengths, 2,268 formatter nonfield changes, 744
damaged placements, and 108 each of omitted PC32, shifted table
destination, shifted literal and altered last literal byte.

```sh
p=research/work-items/RE-002-node115-serde-exchange-byte-visitor
q=research/work-items/RE-002-node115-serde-exchange-expected
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/visitor
python3 -B "$p/rebuild.py" work/visitor
bash "$q/build.sh" work/visitor work/expected
python3 -B "$q/rebuild.py" work/visitor work/expected
```
