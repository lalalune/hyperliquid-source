# RE-010 #3912 · Expected visitors for SideMap and StandaloneOutcome

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source at 056f883f50a. Static comparison, no execution of the node or probes.

## Which visitor generated each message?

All three readers have identical unlinked code under two different models.
Following the vtables through the method bodies distinguishes them. These
are whole FDEs, ELF virtual addresses, and offsets to displacement fields.

| Reader | Offset | Vtable | Expected::fmt | Evidence |
| --- | --- | --- | --- | --- |
| 0x1874120 | 39 | 0x641ce90 | 0x5c4f180 | &str, size 16, alignment 8 |
| 0x1874120 | 97 | 0x642cb38 | 0x22f56c0 | tuple struct SideMap |
| 0x21d31e0 | 106, 365 | 0x6427648 | 0x26a1640 | an array of length 2 |
| 0x21d31e0 | 417 | 0x642c100 | 0x5c4ef80 | ExpectedInSeq |
| 0x3b2cf90 | 106, 365 | 0x646f498 | 0x38db7c0 | an array of length 2 |
| 0x3b2cf90 | 417 | 0x6473b80 | 0x5c4ef80 | ExpectedInSeq |

The MessagePack visitor at 0x1874120 names the struct variant
`UnvalidatedTemplateRole::StandaloneOutcome` with one element via its
length descriptor at +32. The invalid-type path at +97 expects the
newtype `SideMap`. In the parent at 0x1aabd20 the instructions at
0x1aac2b0 and 0x1aac5e9 both load `SideMap` from 0x5ea8db. The call at
0x1aac9cc reaches the 220-byte visitor that the [sequence visitor comparison](../RE-005-action-expected-180f630/README.md)
excluded. The [spot deployment readers](../RE-005-i3912-spot-deploy-readers/README.md)
already establish the two-element array model for RegisterSpot. Calls at
0x3b2e8a2 and 0x3b2e965 reach the second 463-byte instance.

## Model and limits

The scratch [build](build.sh) changes just two declarations in the
[existing model](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs).
It uses `SideMap<T>([T; 2])` and `StandaloneOutcome { side_names: SideMap }`.
The default element type for the latter is UnvalidatedString. Other
SideNames fields stay unchanged. Original and modified builds use the same
settings. The shared source stays fixed for earlier evidence replays.
The old models fail at the method bodies in all three cases. The standalone formatter expects “tuple struct SideNames”. The pair
formatter spells out “a tuple of size 2”.

The [export](records.json) keeps compiler bytes and every code relocation.
[Verification](verify.py) follows PC32 to a complete 32-byte table and
checks its sole ABS64 at +24 against a RELATIVE slot in the node. The
complete symbol selects the method across codegen units before compiler
suffixes are removed. All 192 table bytes agree before relocation. For
eight distinct functions 1,170 of 1,326 bytes agree raw and all 1,154
outside the 43 four-byte fields agree. Seven literal or descriptor
references and eight vtable references are checked. Other operands,
including calls and source locations, remain open. No type uniqueness,
new registry credit, unwind comparison or gate change is claimed.

## Offline replay

From the repository root with rustc 1.95.0 (59807616e), LLVM 22.1.2,
locked offline dependencies and a fresh scratch directory, run

```sh
p=research/work-items/RE-010-i3912-sidemap-visitors-115
bash "$p/build.sh" work/side-replay
python3 -B "$p/verify.py" --build work/side-replay --controls
python3 -B "$p/verify.py" --controls
python3 -B -m unittest tests.test_i3912_sidemap_visitors_115
```

The five-unit Action harness supplies the buffered visitors. The small
[direct driver](direct.rs) uses the same model with three final codegen
units to keep the MessagePack sequence visitor out of line. The original
five-unit full build did not emit this section separately in the search.
The [log](offline.log) includes one changed reader opcode, vtable byte,
method opcode and literal per target, all rejected.
