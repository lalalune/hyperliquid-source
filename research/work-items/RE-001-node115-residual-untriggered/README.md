# RE-001 #3929 — which order does each MessagePack tag select?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bdff2bb196. Two empty-attribution snapshot-3 FDEs implement
the derived visitor for the orderbook's UntriggeredOrder. The tag
assignment in the existing RE-008-fam-a-order-decoders probe is reversed
for these readers. This packet changes only a private build copy.

## Reproduce

Run in the repository root on Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use fresh directories at the indicated
depth. No captured or compiled executable runs.

```sh
p=research/work-items/RE-001-node115-residual-untriggered
(cd "$p" && sha256sum -c MANIFEST.sha256)
a=$(mktemp -d work/orderA.XXXXXXXX)
b=$(mktemp -d work/orderB.XXXXXXXX)
bash "$p/build.sh" "$a"
bash "$p/build.sh" "$b" original
python3 "$p/check.py" "$a" "$b"
objdump -d -Mintel --start-address=0x38b2cd0 --stop-address=0x38b2fd0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3328470 --stop-address=0x3328b59 artifacts/node/115/hl-node
```

The MIT RE-008 state library is built offline and locked with four Cargo
jobs. Both experiments restrict the exercise function to the PerpMarket
and SpotMarket MessagePack instantiations. Only the enum definition
differs between experiments. The two ThinLTO links per library use the
same jem_abi, retained entry probe, checked overflow, 16 codegen units and
optimization level 3. The checker reads saved ELF objects. Its optional
--register flag writes evidence and upserts the orderbook shard.

## Evidence

ELF VAs below use .text file offset VA minus 0x1000. Both 710-byte callers
test for one map entry before the measured call. The common first callee
0x3328470 dispatches to visit_bytes 0x38b2cd0 at 0x3328891 and 0x332891b,
and visit_str 0x38b2d90 at 0x3328946. The latter compares a single byte
with 0x73 and 0x74 and writes 0x0009 and 0x0109 respectively. Both
visitors reference 0x646e2d0, whose two dynamic pointers and lengths
resolve to s then t. Each measured reader checks byte zero for 9, then
selects the trailing-stop decoder when byte one equals 1. A different
first byte takes the error path. The successful copies span 216 and
200 bytes respectively.

| FDE, end exclusive | Caller and site | s → TriggerOrder | t → TrailingStopOrder |
| --- | --- | --- | --- |
| 0x38b2dd0..0x38b2ed0 | 0x2f3aaa0 at 0x2f3ad34 | 0x30480b0 | 0x30c99e0 |
| 0x38b2ed0..0x38b2fd0 | 0x2f3b480 at 0x2f3b714 | 0x32e8ad0 | 0x304a010 |

The four payload bodies were independently compared by RE-008-fam-a-order-decoders.
Here each referenced any_inner specialization again agrees outside object
relocations. The tag reader and both byte and string handlers do too.
The enum's concrete variants, their payloads and serde attributes determine
the generated dispatch. That supports orderbook ownership despite the
use of rmp-serde and serde_core. RE-008-alt-order-tuple-decoders identifies
the enclosing rows. These visitors do not establish a public action schema.

## Comparison and limits

The original s TrailingStop, t Trigger declaration produces 249 bytes twice.
Putting Trigger first while retaining that old tag assignment reproduces
the dispatcher shape but contradicts the string reader. Putting Trigger
first with s and TrailingStop second with t reproduces both dispatchers
and the two tag readers. The original full harness also left unix_millis
unresolved at link time. The focused exercise omits that unrelated root.

Each 256-byte STT_FUNC agrees in 236 raw bytes and all 236 bytes outside
three PLT32 calls and two GOTPCREL memcpy operands. All addends are -4.
The checker resolves every operand, checks the imported memcpy slot,
rejects the sibling's displacements and a truncated extent, and flips one
bit at each position in turn. CFI and length agree after excluding the
CIE and start references. Neither FDE has an LSDA. comparison.json records
both builds' common result, hashes, controls and each relocation. bodies.bin
stores the one shared compiler body once. Two disjoint FDEs receive one
registration each. No helper receives credit here.

Pairing the two compiled market names with the two addresses is conventional.
The identical dispatcher bytes cannot distinguish them. The helper controls
mask only four-byte relocation fields and leave their own callees, data,
jump tables, vtables and unwind placement open. The callers measure 656
versus 710 bytes. Next compare their unit-variant and error cleanup paths.
No full identity or gate change.
