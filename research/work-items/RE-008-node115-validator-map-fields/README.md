# RE-008 #3926 · Validator stake and attested round JSON fields

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference fafd4f6fbf. Consensus callers, two foundation dependency
windows for serde_json 1.0.154. No first-party credit or gate change.
All addresses are ELF virtual addresses with exclusive ends.

## Evidence

| Field | Caller FDE | Key | Call | Adapter FDE | Collector |
| --- | --- | --- | --- | --- | --- |
| validator_to_stake | 0x4d52510..0x4d52680 | 0x917330 | 0x4d525c3 | 0x51120f0..0x51123e7 | 0x4ffdd80 |
| validator_to_attested_round | 0x4ec87d0..0x4ec89df | 0x918990 | 0x4ec88df | 0x51123f0..0x51126e7 | 0x502a5f0 |

[census.py](census.py) checks the key load, length, input register,
and call for both the [optional stakes](../RE-008-node115-optional-stakes/README.md)
and [timeout certificate](../RE-008-node115-consensus-json-value-serialize/README.md)
paths. Each adapter copies the field name and replaces any owned
pending key. The input word at +0 is compared to 1 << 63. In the
tree case the pointer at +8 selects whether to read the count at +24.
In the deque case a zero length bypasses the split computation.
Nonempty deques split at the end of the allocation, with a stride
of 32 bytes. The two paths converge at adapter+0x13e to write the
iterator at rsp+24 before the call at +0x179.

A failed collection releases the owned key. The success path inserts
at 0x4ef0f40 and cleans up any displaced value via 0x50f0750. The
alternate raw-value path compares two overlapping 16-byte fragments
of `$serde_json::private::RawValue` and returns an error even for
the reserved name. See [offline.log](offline.log) for constants,
dynamic slots, xref bytes, object symbols and control results.

## Implementation and comparison

[probe.rs](probe.rs) adapts the MIT [map and iterator model](../RE-008-node115-serde-json-newtype-variant/harness/cons/src/lib.rs)
and the [stakes probe](../RE-008-node115-stakes-field/README.md).
It uses cons::Address with u64 or cons::Round. The types are inferred.
The two configurations share a serialization context to isolate the
field. The outer container in the round build is a harness only.
The earlier 770-byte result stored the iterator fields separately.
Inlining both iter and serialize and mapping each pair to itself
reproduces the merged stores. This is a code generation observation.
It does not recover the original spelling. Passing the iterator
directly with both inline requests produces 780 bytes in each control.
An exploratory build with both map types together produced 764 each.

Each complete STT_FUNC has 703/759 equal bytes before relocation,
703/703 outside fourteen four-byte PC32, PLT32 and GOTPCREL operands
with addend -4, and 759/759 after S + A - P at checked destinations.
Zero raw-equal windows. The two [object bodies](bodies.bin) have the
same hash but distinct symbols and collector relocations. Each physical
FDE is counted once across its callers. Swapping collector endpoints
fails even though the masked bytes still match. The verifier checks
four RELATIVE slots, memcpy GLOB_DAT, the resume PLT entry and both
constant vectors. There is no vtable dispatch in these adapters.

The CIE excluding personality displacement, FDE range, CFI excluding
trailing padding and 24 bytes of LSDA including padding agree. Frame
links and relocated frame addresses are excluded. Two builds per type
agree. All 1,518 single low-bit mutations, truncations and extensions
fail. [census.json](census.json) records bounds, hashes and operands.

## Reproduce

Linux x86-64, Python 3.12 with pyelftools, rustc and Cargo 1.95.0.
[build.sh](build.sh) uses the two locked offline builds from the stakes
probe, ThinLTO, O3, PIE, checked overflow, 16 units and three LLVM
threads. Only compiler output is inspected. Run from the repository root.

```sh
d=research/work-items/RE-008-node115-validator-map-fields
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/validator-map-fields.log
cmp "$d/offline.log" work/validator-map-fields.log
objdump -d -Mintel --start-address=0x51120f0 --stop-address=0x51126e7 artifacts/node/115/hl-node
```

The displaced value drop matches 365/365 outside RELA. Insertion is
475/1957 bytes and each collector is 451/763 bytes in this build.
The call destinations are bound, but these helper implementations,
nested relocations, outer types, whole-image layout and runtime
behavior remain open. Next examine the out-of-line Map::try_fold
in the collectors and test whether both caller and collector can
match together.
