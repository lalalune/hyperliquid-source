# RE-005 #3912 · SettleQuestion2 in the two MessagePack writers

Component action-wire. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dce6a79d39. Static analysis only. Does a two-field tuple struct
explain the inline pair writer at the end of each settlement payload?

## Evidence

The call at 0x2901fe9 in 0x2901c80..0x2902a59 enters
0x29002a0..0x29005c8. At 0x2901fbb and 0x2901fca two movabs
instructions supply the last and first eight bytes of the 15-byte
key `settleQuestion2`. The stores overlap by one byte. The call at
0x2902d33 in 0x2902a60..0x29032c2 enters 0x29000d0..0x2900297
after the load at 0x2902d08 of the same key at 0x5ff317.
All four bounds come from .eh_frame. The build checks the two
OutcomeDeployOperation caller bodies, literals, table targets and
object relocations naming the selected child at offsets 874 and 724.
The caller comparisons give 3195/3545 and 1833/2146 raw matches,
respectively, with differences confined to relocations. Both callers
already have windows. The checker follows the direct OutcomeDeployAction
route to avoid counting a second compiled instantiation of the same shape.

Both children pass the word at payload offset 48 to the integer writer
and the collection at 56 to a newtype writer with `UnvalidatedCollection`.
The closing pair uses the pointer and length words at 8/16 and 32/40.
The 808-byte function has `question` as an immediate at +112. The
455-byte one references it through .rodata. The other two field names
are `outcomeSettlements` and `nameAndDescription`.

## Implementation and comparison

[build.sh](build.sh) compiles copies of the MIT RE-010 action serializer
against the locked rmp 0.8.14 / rmp-serde 1.3.0 harness. A two-field
tuple struct with two UnvalidatedString fields follows the independent
[decoder model](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs).
This infers a compatible representation. MessagePack alone does not
establish the Rust spelling. Only the copied SettleQuestion2 changes.
The ordinary pair control emits 514 and 368 bytes with an outlined
serialize_field call. A tuple struct uses serialize_tuple_struct, which
writes the array length directly in this version of rmp-serde.

| Start | Extent | Raw equal | Outside relocations | Result |
| --- | ---: | ---: | ---: | --- |
| 0x29002a0 | 808 | 748 | 748/748 | relocation-qualified |
| 0x29000d0 | 455 | 397 | 397/399 | unmatched |

The [object records](comparison.json) list every differing offset.
The [bytes](bodies.bin) contain both complete functions. Only the
808-byte result is eligible. It masks 12 PLT32 and three PC32 operands
of four bytes each, addend -4. The other body has ten PLT32 and four
PC32 operands. The checker verifies the referenced strings, compares
all four CIE and CFI records and checks absence of LSDA. It rejects
changed literals, a shortened extent and mutations at either end, in
the immediate key and at a call opcode.

At +268 in the shorter child, the object has `41 80 7e 0b 00 74 1a`
and the node has `41 80 7e 0b 01 75 1a`. For a valid Boolean named-mode
byte, both skip the third key when false. An invalid byte such as 2
distinguishes them. The immediate and conditional opcode remain fixed
differences at +272 and +273.

## Reproduce
The build extracts the serializer at the reference above with git archive.
The later OrderWire change in df04e8870d affects code generation across
the crate. The locked dependencies and harness sources are unchanged.

From the repository root on Linux x86-64 with Rust 1.95.0 and Python 3.
The script saves ThinLTO objects under work/ and never runs the binaries.
[offline.log](offline.log) records the builds and comparisons.

```sh
p=research/work-items/RE-005-i3912-settle-question
for n in c d; do
  bash "$p/build.sh" "work/oqfresh12$n"
  python3 "$p/check.py" --objects "work/oqfresh12$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

Eight reserve calls in the matched body reach 0x231e050 with matching
helper code outside relocations. The integer, newtype and two string
calls still have different callee sizes (object/node 926/901, 1254/727
and 532/650 twice). Three length writes in the negative comparison
match their callees outside relocations. Its other seven calls remain
open. No child vtable or jump table is used. Link placement, transitive
helpers, data identity and whole-ELF equivalence remain open. No gate
change. Next isolate the 727-byte collection writer and check whether
its inlining changes the final named-mode branch.
