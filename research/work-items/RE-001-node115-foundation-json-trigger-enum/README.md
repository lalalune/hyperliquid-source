# RE-001 #3906 · Untriggered order values in four foundation L1Map readers

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. Static only. Which tags and cleanup paths account
for the unregistered direct callees in the two markets and both formats?

## Evidence

Full .eh_frame extents in ELF VAs, paired with equal-length post-ThinLTO
STT_FUNCs. The two MessagePack entries implement rmp-serde's deserialize_enum
and carry foundation / vendored-crates allocation. The two JSON entries are
derived Deserialize implementations with embedded named order dispatch.
Following [the orderbook visitors](../RE-001-node115-residual-untriggered)
their owner is orderbook. No new foundation first-party credit.

| Map caller / call | Callee range | Inferred market | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| 0x3738b00 / 0x3738c12 | [0x2f3aaa0,0x2f3ad66) | Spot | 668/710 | 662/662 |
| 0x374a4c0 / 0x374a5d2 | [0x2f3b480,0x2f3b746) | Perp | 668/710 | 662/662 |
| 0x3765100 / 0x376522d | [0x38d1e20,0x38d2251) | Spot | 959/1073 | 949/949 |
| 0x373f1e0 / 0x373f30d | [0x38d2260,0x38d2691) | Perp | 959/1073 | 949/949 |

The MessagePack callers pass UntriggeredOrder at 0x4530a0 and the
s,t array at 0x646e2d0. Their market assignment follows the upstream
[book paths](../RE-001-node115-foundation-rmp-trigger-rows). The callee
tests map length against one at +0x1af, +0x1cd and +0x284. Its call
at +0x294 reaches 0x38b2dd0 or 0x38b2ed0. Rebuilt visitors agree
outside their fields, including the common tag reader 0x3328470 and
market-specific s and t destinations (0x30480b0 and 0x30c99e0 or
0x32e8ad0 and 0x304a010). The unit fallback calls 0x30479b0 and
0x3047d30. Both 118-byte helpers qualify.

The JSON object tag parser 0x3f7ec50 compares one byte with s at
0x3f7ed03 and sets eax to zero on equality. The t path sets al to
one at 0x3f7ed1e. The colon path stores al at 0x3f7eda8. At reader
+0x11f the zero branch selects TriggerOrder, two indicates failure
and one selects TrailingStopOrder. The derived names at 0x7d2903
and 0x7a1538 and field tables at 0x648bfd8 and 0x646e858 agree with
the compiled data. Spot calls 0x408fc50 and 0x4086e20, both reaching
0x4068410. Perp calls 0x40f9950 and 0x40bf270, both reaching 0x3fe29b0.
These paths use [the price and OrderCore pairing](../RE-006-json-orders-1ebf600).
The unit tag path at 0x3fb9d40 also compares s then t. A string alone
cannot supply the newtype payload. Replay checks the newtype variant
description and the Expected vtable slot at 0x647b348+24.

## Implementation and controls

MIT Rust probes reuse the [book rows](../RE-001-node115-foundation-json-book-pairs)
visitor, optional size model and the corrected MessagePack tag order.
The unmodified library declaration has the payloads reversed. A first
JSON build with that declaration emitted 1038 bytes. With Trigger first
but the tags reversed, both 1073-byte bodies still qualify. The negative
build isolates this false positive. Tag comparisons fail at offsets
189 and 198 of the unit helper and 181 and 203 of the object helper.
Both positive helpers qualify and reference the same two names.
The extra Event reader supplies cleanup context only.

message.rs reuses keep.rs from [the enum reader packet](../RE-002-node115-part-vendored-crates-14-rmp-enum-readers).
Retaining an I/O error behind a trait object keeps its destructor argument
by pointer. The normal and unwind calls at +0x24d and +0x2b3 both reach
0x3025e80. Its 209 bytes qualify. Without that use the drop is 206 bytes
and the two readers shrink to 656. Both EOF records and both copies of
failed to fill whole buffer agree. This does not identify a particular
vtable use in the original program.

Four disjoint placements from four market-specific symbols, two distinct
compiled body hashes, zero fully raw matches. 3254/3566 bytes agree raw,
3222/3222 outside 86 four-byte PC32, PLT32 and GOTPCREL fields, addend -4.
The sibling comparisons pass masking and fail the binding lists at one
MessagePack field or four JSON fields. Every single displacement mutation
fails the binding check. Shifted starts and opcode flips fail comparison.
[bodies.bin](bodies.bin) stores each unlinked body. [census.json](census.json)
preserves hashes, raw differences, field names, offsets, destinations and
exception tables. CIE and FDE bytes agree excluding personality, CIE
reference, initial PC and LSDA pointer. Personality slot and LSDA bytes
are checked separately. [offline.log](offline.log) records repeat builds,
targets, helper comparisons, data, controls and misses.

## Reproduce

Run from the repository root with fresh paths on Linux x86-64. The EVM
rows packet supplies locked offline archives. rustc 1.95.0 (59807616e),
ThinLTO, opt-level 3, 16 units, overflow checks, v0 symbols, Python 3.12
with assertions, pyelftools 0.33, Capstone 5 and GNU c++filt.
Neither the node nor either probe runs.

```bash
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
a=research/work-items/RE-001-node115-foundation-json-trigger-enum
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$a/build.sh" work/enum75$i work/deps75$i
  bash "$a/message.sh" work/msg75$i work/deps75$i
done
bash "$a/build.sh" work/enum75c work/deps75a control
bash "$a/message.sh" work/msg75c work/deps75a control
python3 -B "$a/rebuild.py" work/msg75{a,b,c} work/enum75{a,b,c} >work/replay75.log
cmp "$a/offline.log" work/replay75.log
(cd "$a" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$a" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used rebuild.py --write, census.py --register and make catalogue.

## Remaining gaps

Lengths compiled/target are 1078/1105 and 858/868 for map callers,
1768/1769 for the MessagePack tag reader, 207/102 and 207/71 for JSON
peek_error and error, and 3891/3923 for both trailing-stop readers.
Both TriggerOrder readers, the JSON error drop and both OrderCore drops
qualify. One compiled OrderCore destructor symbol serves both markets
but corresponds to distinct 62-byte destinations. The read.rs location
uses line 597 versus 570, column 9. de.rs agrees at 1882, column 17.
Path lengths differ. No helper credit or claim of full linkage,
transitive data, vtable or unwind closure, original optional field choice,
runtime behavior or identity. No gate change. Next isolate the one-byte
difference at 0x3328470 and check whether both tag forms still agree.
