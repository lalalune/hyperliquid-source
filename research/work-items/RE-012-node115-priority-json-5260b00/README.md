# RE-012 #3927 | Gossip priority JSON decoder

Node-runtime, Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 53d516ec0e. MIT. Static Rust comparison of the derived
NodeGossipPriorityConfig reader. No acceptance change.

## Evidence

The [reader packet](../RE-012-node115-gossip-reader-50db930/README.md)
ends at the call from ELF VA 0x5257cfb to 0x5260b00. The new comparison
covers [0x5260b00, 0x52615bd), the only overlapping FDE (0x1338930).
The visitor table at 0x64a44c8 has zero drop and size words, alignment
one and a relative relocation at +24 for 0x5a2f3f0. Its compiled formatter
matches the target's 25-byte function and the 31-byte text
`struct NodeGossipPriorityConfig`. No additional formatter credit.

In the sequence arm the calls at 0x5260fa6 and 0x5261038 require a
boolean followed by a map if present. The empty first slot at 0x5260fe9
zeroes ebp. A missing second slot at 0x52610cf gives the words
[0, 8, 0, 0]. In the object arm 0x5261071 masks the flag to one bit and
0x5261079..0x52610ab selects the same map default for the missing tag
0x8000000000000001. Output places the boolean after 32 bytes of map
storage. Duplicate errors name `enabled` at 0x92044f and
`ip_to_override_index` at 0x920456. Unknown values go to 0x52590c0.
Dropping a nonempty ring multiplies its capacity by 16 at 0x5260e9f.
The high-bit tree variant calls 0x52489e0 instead.

### Types beyond the outer reader

The map decoder calls 0x5975d60 at 0x4dabb59 for an object. Its calls
at 0x5975dfb and 0x5975e96 read the key and index. For an array the
decoder calls 0x599d880 at 0x4daba01. That visitor calls 0x525cf50,
whose calls at 0x525d069 and 0x525d0f7 reach the same two readers.
Both visitors pass the resulting vector to 0x4dacc40.

The key reader 0x5ab1510 supplies the 12 bytes `IPv4 address` at
0x91b2f0 to 0x525f3f0. The index reader 0x525a510 refers to both
0x64b3430 and 0x64a4038. Both +24 slots relocate to 0x5942630,
which prints the five bytes `usize` at 0x94518f. These edges constrain the
payload to IPv4 and the index to usize. The actual key has another layer.

### Tagged key

The call at 0x5ab15db checks the variant using 0x525d5b0. At 0x525d678
it expects length two and at 0x525d685 compares against `Ip` at
0x93a200. The single-entry variant table at 0x64b7cb8 points there.
The object arm invokes the IPv4 string reader 0x525f3f0 at 0x5ab1615.
The string arm uses 0x525da90 at 0x5ab158d and reports a missing
newtype payload through the expectation at 0x64a41e0. This supports
an externally tagged `Ip(Ipv4Addr)` key. In the independent Rust test
`{"Ip":"192.0.2.1"}` succeeds and a bare address, wrong case, IPv6 or
unit variant fails. This does not establish a successful nonempty
object map. The array of pairs permits a structured key.

Two [key builds](key.sh) from [key.rs](key.rs) match the entire
[0x5ab1510, 0x5ab175d) STT_FUNC and FDE 0x13ae240 with 528/589
raw equal, 517/517 outside 18 bound four-byte relocations. All 589
low-bit mutations and both length changes fail. The LSDA at 0x3ee6b8
matches for 36 bytes. The initial CFI equality check failed because
the object's 76-byte FDE ends with four DW_CFA_nop bytes absent in the
72-byte target FDE. Both records are retained and checked for exactly
that difference after excluding the length, CIE reference, initial PC
and LSDA pointer. A public unmangled read_key returned the output
pointer in rax, producing 592 bytes. An internal function called from
key_ok removes that move. The three helper comparisons at 0x525da90,
0x525d5b0 and 0x525f3f0 replay their compiled constants and fields without
adding rows. An initial build before adding the test differed in metadata.
The two recorded clean builds both include the test source.

### Pair reader

With the tagged key and usize, the [pair probe](pair.rs) also matches
the full helper at 0x525cf50..0x525d259. This is the sequence visitor's
call at 0x599d8ed. Its 0x525d069 and 0x525d0f7 operands bind directly
to the Ip and usize decoders. Both builds give 666/777 raw and 665/665
outside 28 four-byte relocations, matching CFI (FDE 0x1338558) and
the 64-byte LSDA at 0x39c480. All 777 mutations and two length changes
fail. This serde_json helper gets no first-party credit. The plain
IPv4 control produced 797 bytes. In the tagged build the enclosing
object and sequence visitors still differ (607 vs 606 and 360 vs 376),
as does the enclosing map decoder (1,684 vs 1,732). No single probe
matches every layer.

## Implementation and comparison

[priority.rs](priority.rs) adds the two fields to the MIT
[JSON struct reader probe](../RE-002-node115-elf-json-struct-readers/README.md).
The first-party code here is a specific derived configuration visitor.
Its JSON machinery uses the locked serde 1.0.229 and serde_json 1.0.154.
The Read and TreeMap parameters model the opaque decoder boundary,
alignment, niche and drop. The two u64 words model a 16-byte row.
They do not identify the key and value. A separate trial with an
IPv4Addr/usize SmallMap wrapped in a transparent newtype produced 3,018
bytes, so it did not qualify. That result alone cannot rule out IPv4.

An independent layout control isolates the 0x4dab910 map reader using the locked
[wave 4 workspace](../RE-001-node115-foundation-small-map-json-wave4/README.md),
four codegen units and drop_by_reference. Adding a concrete
`SmallMap<Ipv4Addr, usize>` instantiation gives the same object body as
the existing layout probe in two builds. Both visitor symbols carry these
types and bind to the observed destinations. The reader matches 1,597
of 1,732 raw bytes and 1,580 of 1,580 outside the 38 fields. The reader
body alone cannot discriminate between the concrete types and a layout
twin. In particular this probe omits the Ip wrapper recovered above and
cannot serve as a wire decoder.
The visitor bodies remain partial. For objects the probe gives 596 bytes
against 606. For sequences it gives 364 against 376. Neither is registered.

[census.json](census.json) records raw post-ThinLTO bytes, ELF hashes,
symbol relocations, data, calls, visitor and unwind records. Both builds
yield the same STT_FUNC. 2,509/2,749 bytes equal before placement,
2,505/2,505 outside 61 four-byte PC32, PLT32 or GOTPCREL fields with
addend -4. The fixed destination list checks every field, including
repeated targets. The reader replay checks the constants and visitor,
resolves GOT slots and checks panic path suffixes and line/column.
The known read.rs difference is line 597 in the probe versus 570 in
the node. FDE instructions agree excluding the CIE backlink, initial
PC and LSDA pointer. All 172 bytes of the LSDA at 0x39c7b8 agree.
All 2,749 low-bit flips and two extent changes are rejected.

The retained object comparisons at 0x525f900 (boolean),
[0x4dab910](../RE-001-node115-foundation-small-map-json-wave4/README.md)
(map), 0x525b9b0 (result cleanup) and 0x525c430 (map cleanup) replay
against their existing shard records. None gets another window. Those
comparisons retain their original masks and type limitations.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, GNU binutils and rustc 1.95.0. Only synthetic Rust tests execute.
The tests omit map values because Read is a compile-only stand-in.

```sh
d=research/work-items/RE-012-node115-priority-json-5260b00
bash "$d/build.sh" work/struct8a
bash "$d/build.sh" work/struct8b test
bash "$d/build.sh" work/vis8a map
bash "$d/build.sh" work/vis8b map
bash "$d/pair.sh" work/tagstruct8a
bash "$d/pair.sh" work/tagstruct8b
bash "$d/key.sh" work/ipcall8b
bash "$d/key.sh" work/ipcall8c
cargo +1.95.0 test --manifest-path work/ipcall8b/Cargo.toml --locked --offline -j5 priority_key
python3 -B "$d/census.py" work/struct8a work/struct8b --maps work/vis8a work/vis8b --keys work/ipcall8b work/ipcall8c --pairs work/tagstruct8a work/tagstruct8b
python3 -B "$d/census.py"
objdump -d -Mintel --start-address=0x5260b00 --stop-address=0x52615bd artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[build.sh](build.sh) copies the reader workspace under work/ and uses its
release profile with 16 codegen units, checked overflow, ThinLTO and saved
objects. No executable is linked for comparison. See [offline.log](offline.log).
Pass --write with two builds to refresh the exports. Register only the
configuration and key readers through tools/register_census_delta.py and tools/shard_byte_windows.py.

## Limits

The map and tree implementations are separate comparisons or stand-ins.
The project has no single linked equivalent, complete callee closure or
component denominator. Next resolve the vector growth slot at 0x64ebe70 and
the length reload across next_element in the tagged visitor.
