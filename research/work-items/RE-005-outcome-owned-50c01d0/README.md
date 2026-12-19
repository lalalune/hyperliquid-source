# RE-005 #3912 · Owned MessagePack outcome payloads

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5a91753f8175161261137a5c96d13eb. Which payload
representations explain the first three dispatch slots of the owned
OutcomeDeployOperation writer, including its sideNames calls?

## Evidence

ELF VAs, end exclusive. The dispatch FDE [0x50c7b10, 0x50c88e9)
loads the signed relative table at 0x91a1fc at 0x50c7b43.
Slots 0, 1, 2 enter 0x50c7b53, 0x50c7ef1, 0x50c7d83.
The first two tags occupy 59 consecutive bytes at 0x91b4f8.
The third arm writes settleOutcome with overlapping immediate stores
through 0x50c7de4. [offline.log](offline.log) gives the E8 encodings.

| Inferred payload | Call | FDE | Raw equal | Fixed equal | Fields |
|---|---|---|---:|---:|---:|
| OutcomeArgs | 0x50c7b9a | 0x50ca9d0..0x50cac9a | 669/714 | 658/658 | 14 |
| RegisterTokensAndQuestion | 0x50c7f61 | 0x50cad30..0x50cb07a | 777/842 | 762/762 | 20 |
| OutcomeSettlement | 0x50c7df9 | 0x50c01d0..0x50c0576 | 874/934 | 858/858 | 19 |

The three writers use the flag at serializer offset 0x1b to choose
a map or array marker with 3, 4 or 5 fields. The first and third pass
the string SideMap at 0x91b3d1 to 0x52f13c0 from 0x50cab67 and
0x50c0408. At 0x52f1417 the helper can request an array of two.
The two string calls at 0x52f1462 and 0x52f1478 take pointer/length
pairs at +8/+16 and +32/+40. Both test the return against 2.
The tuple end at 0x5325140 is reached at 0x52f14ac. A different
path for the extension sentinel loads “expected i8 and bytes” from
0x935e92. SideMap itself has seven bytes and cannot select that path.

## Implementation and comparison

[main.rs](main.rs) extends the MIT [namedOutcomes probe](../RE-005-i3912-named-outcomes/)
with the field order of src/node115-alt-trading-action-serialize/src/outcome.rs.
The question writer was supporting evidence there. Here all three are
rebuilt together with the same Pair tuple struct, Index newtype, and
owned Vec serializer. Sides exposes a variable name to preserve the
extension check. [build.sh](build.sh) reuses that probe's flags and
scratch copies of rmp 0.8.14 and rmp-serde 1.3.0 and forces tuple element
inlining and an outlined tuple end. No captured or probe execution.

Two builds agree on all three STT_FUNC bodies and comparison records.
[bodies.bin](bodies.bin) contains the 2,490 unplaced bytes. Zero raw
matches, three relocation-qualified, zero unequal extents. All 2,278
fixed bytes and 2,320 raw bytes agree. [census.json](census.json)
retains the 4-byte PC32 and PLT32 fields including the +6 addend for
the overlapping question key. [census.py](census.py) checks every
destination, the literals including a cross-object definition, shared
symbol identities and helper comparisons. All three and the 330-byte
SideMap helper have equal decoded CFI rows and no LSDA. All reject
length ±1 and a bit flip at every byte including operands.

The scalar quote_token control gives 726 and 854 bytes. Removing both
Text wrappers from settlement gives 987 bytes. Replacing [Text; 2] by
(Text, Text) keeps all three writers qualified yet alters 21 fixed bytes
in the same-sized SideMap helper starting at +256. This favors array
serialization in this instantiation. Original type names and uniqueness
remain unknown. The caller, siblings, helpers and twins receive no credit.
Deeper relocations including tuple end internals, remaining unwind and
dynamic metadata, original build layout and whole-ELF identity remain
open. No direct vtable operand found. No gate change. Next test the
borrowed writers 0x50c0580 and 0x50cb080 with separate string calls.

## Reproduce

From repository root with empty output directories on Linux x86-64,
Python 3.12, pyelftools, binutils 2.42 and Rust/Cargo 1.95.0. The pinned
RE-010 rmp0814 graph supplies locked offline dependencies. The probe
uses opt-level 3, checked overflow, ThinLTO, three codegen units.

```sh
p=research/work-items/RE-005-outcome-owned-50c01d0
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --no-show-raw-insn --start-address=0x50c7b10 --stop-address=0x50c7f66 artifacts/node/115/hl-node
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/base72 --build --control
bash "$p/build.sh" work/base72 work/own72
python3 -B "$p/census.py" work/own72 >work/check72
diff -u "$p/offline.log" work/check72
python3 -B tools/byte_window_overlaps.py
```

Add `--write` to regenerate the packet data and `--register` to
register via register_census_delta and byte_windows_io in fp-action-wire.json.
Then run `make catalogue` and `make verify catalogue-check`.
