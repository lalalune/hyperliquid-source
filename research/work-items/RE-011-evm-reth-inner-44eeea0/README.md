# RE-011 #3918 | Reth115 block and signed transaction writers at 0x44eeea0 and 0x44f18f0

Component evm. Linux x86-64 artifacts/node/115/hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e1809c5c0c plus RE-011-evm-tx-collect-1768fe0. What does the
MessagePack wrapper write after the seven-byte Reth115 key?

## Evidence

ELF VAs. The wrapper's E8 at 0x4212bc4 reaches [0x44eeea0,0x44ef190),
the complete .eh_frame FDE. The text scan finds this one direct call.
The caller is independently checked against the wrapper object operand.
The writer reads its state byte at +11. A set flag selects a two-entry
map via 0x3d4f6d0, a clear flag a two-element array via 0x3d50270.
The same choice is repeated for the sealed header. Seven calls to
0x41c6110 write keys conditionally. They and the map and array writers
test for success tag 2. A failure is wrapped by storing 1<<63 at output+0
and the two returned words at +8 and +16. Nested serializers return
success as (1<<63)+4 and propagate the three-word error otherwise.

| Input offset | Inferred field | Key VA | Call site | Target |
| --- | --- | --- | --- | --- |
| 0 | outer header | 0x7d3580 | inline | two fields |
| 0x300 | hash | 0x459eb4 | 0x44eefac | 0x3d3fa20 |
| 0 | inner header | 0x7d3580 | 0x44eeff0 | 0x432adb0 |
| 0x320 | body | 0x459e94 | 0x44ef03f | 0x419a000 |
| 0x320 | transactions | 0x7d3520 | 0x44ef089 | 0x41933b0 |
| 0x338 | ommers | 0x7d352c | 0x44ef0ce | 0x415aaa0 |
| 0x350 | withdrawals | 0x7d3532 | 0x44ef114 or 0x44ef16a | 0x4199820 or 0x41a66c0 |

The body opener takes BlockBodyWire at 0x7d3513 and field count 3,
returning the writer reference used for those fields. For withdrawals
the capacity sentinel 1<<63 selects the absent arm. The other arm passes
Withdrawals at 0x7ca2cf, length 11 and the field address. Thus the field
is present in both branches even when its value is absent.

## Implementation and comparison

Independent MIT Rust in wire.rs uses the layout of the 0x176b890
conversion, rmp 0.8.15 and rmp-serde 1.3.0 errors. The generic field
adapter receives the field by reference. Passing the option through a
capturing closure in an earlier probe compiled to 756 bytes, with address
calculation sunk into the present branch. A separate key-only helper
probe produced 776 bytes. No padding or truncation.

Two object builds reproduce one full STT_FUNC. 645/752 raw bytes agree,
644/644 outside 18 PLT32 calls and nine PC32 data operands, each four
bytes with addend -4. No fully raw-equal body. All nine literals agree,
including the two uses of header. Each call symbol reaches exactly one
target FDE and distinct symbols map to distinct starts. Both 76-byte
FDE records agree outside the CIE reference and initial PC. Neither has
an LSDA. census.json records both frames, per-field relocations, helper
extents, binding checks and hashes. bodies.bin holds only object text.

### Signed transaction element

The inner writer calls the sequence helper [0x41933b0,0x419373c)
at 0x44ef089. Its stride is 304 bytes, observable at 0x41933d1,
0x41934cc and 0x4193633. Calls at 0x419346b, 0x41934b9 and
0x41935dd all reach [0x44f18f0,0x44f1bc1). A fourth direct xref at
0x41c810b remains outside this path. The alternate call at 0x419360b
to 0x44f1bd0 remains unmeasured. The sequence itself remains unmatched.
An exploratory rmp-serde 1.3.0 collect_seq build using a 304-byte row
and a simplified element serializer produced 844 bytes vs 908.

The signed writer uses the same two-field map/array choice and shared
key writer as the nested block. Signature goes first at +0xe0 through
0x3d42f10. Transaction follows at +0. The unchecked tag indexes five
signed offsets at 0x7d0240. Each arm writes a one-entry map even in
array mode, then a key and payload at +16. No invalid-tag semantics.

| Tag | Key | Arm | Payload callee |
| ---: | --- | --- | --- |
| 0 | Legacy | 0x44f19ea | 0x44ec9f0 |
| 1 | Eip2930 | 0x44f1b2f | 0x44ed9b0 |
| 2 | Eip1559 | 0x44f1a92 | 0x44ed300 |
| 3 | Eip4844 | 0x44f1ae6 | 0x44ee450 |
| 4 | Eip7702 | 0x44f1a3e | 0x44eeb50 |

The second full STT_FUNC matches 610/721 raw bytes and 609/609
outside 20 PLT32 calls and eight PC32 fields (same width and addend).
The seven key literals agree. The eighth reference is the unequal
unplaced table. All five PC32 table relocations point into the signed
text section and their addends minus entry offsets yield the five exact
target labels. CFI matches under the exclusions above. Recompiling with
Eip4845 preserves text equality and fails a second data comparison.
Together the two complete FDEs have 1,255/1,473 raw bytes equal and
1,253/1,253 nonrelocation bytes equal. Both are relocation-qualified.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0, from root with
the locked dependencies of RE-011-evm-tx-collect-1768fe0 cached.

```sh
D=research/work-items/RE-011-evm-reth-inner-44eeea0
objdump -d -Mintel --start-address=0x41933b0 --stop-address=0x419373c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x44f18f0 --stop-address=0x44f1bc1 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x44eeea0 --stop-address=0x44ef190 artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

census.py builds the existing transaction harness and the locked
MessagePack dependencies offline. It runs rustc +1.95.0 --edition=2021
--crate-type=bin --emit=obj -Copt-level=3 -Coverflow-checks=y
-Ccodegen-units=16 -Clto=thin with the five rlibs in compile_writer.
Static only. Use --write to regenerate. Both ranges are independent
cross-checks of 8e5fc0004b (RE-002-node115-evm-wire-encoders).
This packet supplies the callers and compile harness for the payload,
field and sequence comparisons. It adds no registry entries.
offline.log includes short/long, opcode, missing/duplicate relocation
controls. Recompiling with a misspelled withdrawals key changes only
the literal comparison. Moving the flag to +10 changes nine text bytes.

## Limits

The name and interpretation of the flag, unused writer bytes, logical
Rust types and writer traits remain inferred. Local adapters model the ten block and nine signed
callee boundaries, three shared. No callee, CIE, final placement, linked behavior or
whole-component identity claim. No gate change. Next compare the header at 0x432adb0 and
resolve the transaction sequence at 0x41933b0.
