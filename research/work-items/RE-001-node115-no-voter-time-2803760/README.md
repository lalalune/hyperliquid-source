# RE-001 #3906 · JSON time rows with an empty voter enum

Foundation, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6b6b0126a8. Can the JSON map visitor at 0x2803760 be explained
by a key with no possible variants? Why is there still a sort call?

## Evidence

[The replay](timed.py) checks ELF VAs, caller edges, .eh_frame records
and object relocations. The reader at 0x1e466f0 references the adjacent
`vks` and `hvs` field names. Calls at 0x1e469ad and 0x1e46d00 reach
0x2d5fd50. It calls 0x2803760 at 0x2d5fe41. The complete visitor
occupies [0x2803760, 0x280395d). At 0x28037d6 it calls 0x1de5ef0
for an element. The latter calls the enum reader at 0x2831760
from 0x1de600d. Both variant readers, entered at 0x1e1f930 and
0x1deb410, reference the same format bytes at 0x43fdff including
`there are no variants`.

The row size is 12 bytes. For example 0x2803833 shifts capacity by
two before scaling by three to release the vector. At 0x2803861 a
count of at least two selects the sort through GOT slot 0x64e69b0.
The return jumps to the same deque setup as a short input. At
0x280388a the visitor calls 0x24d26f0 to shrink the deque. It also
retains a duplicate-key error reference at 0x28038e5. These emitted
paths do not establish that any key can be successfully parsed.

The empty enum, field labels and stride support the NoVoter and Time
model of AddressVotes in the MIT RE-008-alt-state-type-decoders
harness. Time has the required layout. No accepted row demonstrates
the value's nominal type. The [unit visitor](../RE-001-node115-no-voter-2814490)
has a different parent and consumes a copied-byte sequence.

## Implementation and comparison

[src/lib.rs](src/lib.rs) adapts the MIT SmallMap builder from
RE-001-node115-foundation-smallmap-content-wave5 and imports its
visitor directly. It sorts pairs and checks adjacent keys in a loop.
The external SmallMap probe with an `any` closure gave 513 bytes,
including a separate call to the predicate. The local loop gives
509. An exploratory strictly-increasing test also matched. Replacing
the loop with deduplication and a length check gave 503. The result
does not identify the original Rust spelling or establish a duplicate
policy on reachable nonempty input.

Two clean locked builds produce [the body](bodies.bin) and
[one record](census.json). Zero raw-equal functions, one relocation-
qualified comparison. 474/509 bytes match raw and 473/473 outside
nine four-byte PC32, PLT32 or GOTPCREL fields with addend -4. Each
destination is checked. Five single-byte controls fail, including the
two-row threshold and error length. Redirecting each masked operand
passes masking alone and fails binding. The CFI and 32 LSDA bytes
match.

[offline.log](offline.log) also reports separate comparisons of the
537-byte row reader, 285-byte enum reader, 296- and 290-byte variant
readers and 362-byte deque shrink function. All five match outside
their object fields, including CFI and LSDA where present. These
support the interpretation without adding any helper registrations.
The grow and sort slots resolve to 0x43bd2b0 and 0x36fac10. Their
bodies, remaining formatting and allocation paths, full vtables,
CIE, final relocation placement and whole ELF identity remain open.
Next compare the sort specialization for the uninhabited key.
No gate changes.

## Reproduce

Use Linux x86-64 from the repository root, with dependencies cached
for locked offline builds. The script prints versions and checks both
rustc 1.95.0 ThinLTO builds. All comparisons are static.

```sh
p=research/work-items/RE-001-node115-no-voter-time-2803760
bash "$p/check.sh" >work/no-voter-time.log
cmp work/no-voter-time.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
