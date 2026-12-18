# RE-005 #3912 · CSigner owned MessagePack variant at 0x471d460

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c63211e846. Component action-wire, dependency vendored-crates.
Which serializer writes the voteJail header for the owned buffer, and
where does its behavior diverge from the named writer? One complete
FDE. No additional credit for callers, twins or acceptance gates.

## ELF observations

The call at 0x36b5037 in 0x36b3f80 passes Action, CSigner, type and
CSignerAction to 0x46da060. That 1,186-byte caller passes voteJail
(length 8, two fields) at 0x46da0eb to this helper. census.json
preserves these blocks and the corresponding compiled voteJail call.

FDE 0x12c1aa0 spans [0x471d460, 0x471d6e8). Offsets are decimal.

* The delegate is at +0x40 in the serializer. +28 compares vector
  capacity and length. +31 branches on a full buffer to +501 to
  reserve one byte via 0x43bd910 at +526. The store at +51 writes
  0x82, the MessagePack prefix for a two-entry map.
* +109 calls 0x41b54b0 for the first entry. +134 compares against
  0x8000000000000000 and +138 selects the buffered path at +206.
  The direct call at +151 and buffered call at +215 both target
  0x41c6610. In contrast the named writer at 0x46da980 calls
  0x471cf80 at 0x46daa0b, whose two string calls target 0x41c6110
  and 0x41c6610 respectively.
* On buffered success +226 checks a u32 count against -1. Overflow
  jumps at +233 to +543. Both binaries reference rmp-serde
  src/encode.rs line 525 column 17. Full path hashes differ.
* +245 loads the field count. +307 through +317 multiply by 80,
  and +318 through +332 bound the count by floor((2^63-1)/80).
  Excessive counts reach +333 with alignment zero. +390 sends zero
  bytes to +426 for pointer 8 and capacity zero. Allocation at +403
  handles null via the same error handler with alignment 8. Success
  stores capacity, pointer, zero length and a name slice at +460
  through +479.

## Reconstruction and controls

driver.rs uses rmp_serde::Serializer::new(Vec::new()).with_struct_map()
on a tagged subset. The stores and stride support serde buffering a
vector of (&str, Content) pairs. Type names and the original compiler
profile remain inferences. The build uses the locked dependencies and
a temporary copy of serde 1.0.229. It outlines the tagged unit and
struct variant methods and the struct variant end method, inlines
field serialization, hints inlining on the as-map constructors and
uses ? for nested Content boxing. The vendor tree is unchanged.

Two fresh rustc 1.95.0 builds at opt-level 3 with overflow checks,
ThinLTO and eight driver codegen units reproduce 592/648 raw bytes.
The object and linked comparisons agree on all 592 bytes outside
fourteen four-byte PC32, PLT32 and GOTPCREL operands with addend -4.
Two units give 614 bytes. The checks reject short and long bodies
and flip one bit per byte, checking destination changes inside each
relocation. CIE and FDE agree outside the personality displacement,
CIE distance, initial PC and LSDA displacement. All 32 LSDA bytes
agree. Both personality bodies span 1,439 bytes with identity open.
Three unwind calls resolve through named PLT slots.

## Remaining gaps

The compiled caller spans 1,219 bytes. Helper sizes in node/build
order are 219/222 for serialize_entry, 532/498 for write_str,
194/178 for malloc and 165/152 for sdallocx. Reserve, allocation
error and checked-add panic agree outside their own relocations.
Nested destinations, allocator internals, helper unwind and placement
remain open. No vtable dispatch observed here. Next isolate Content
moves and field vector growth in the two callers. No runtime or
whole-program claim.

## Reproduce

From the repository root with GNU binutils, pyelftools and cached
locked dependencies, using fresh output directories. Static readers
are shared with RE-005-i3912-tagged-order-arms and checks adapted
from RE-005-i3912-csigner-variant. Neither node nor probes run.

```sh
d=research/work-items/RE-005-i3912-csigner-owned-variant
bash "$d/build.sh" work/lane27/oc
bash "$d/build.sh" work/lane27/od
python3 -B "$d/census.py" --builds work/lane27/oc work/lane27/od
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

offline.log records the same files staged under work/lane27/owned.

Add --write to the two-build command to regenerate census.json and
bodies.bin. Initial registration uses `python3 -B "$d/register.py"`
and `make catalogue`.
