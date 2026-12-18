# RE-005 #3912 · Buffered ModifyAqav2 field handling

Component action-wire, dependency vendored-crates. Sole target Linux
x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF VAs, half-open FDE ranges. No binary execution or gate change.

## Question and comparison

Which buffered reader matches ValidatorL1VoteAction::ModifyAqav2?
The [decoder inventory](../RE-001-node115-decoder-type-names/functions.tsv)
identifies two readers by the same 65-byte expectation. This variant
was open in [the action decoder comparison](../RE-010-alt-action-deserializers/README.md).
Using the family B harness at af2f3f58c4 and retaining
deny_unknown_fields on ValidatorL1VoteAction gives both matches.

| Error type | Complete FDE | Permissive size | Strict size | Raw equal | Equal outside relocations |
| --- | --- | ---: | ---: | ---: | ---: |
| serde_json | 0x214fe50..0x2150f63 | 4,844 | 4,371 | 3,992 | 3,951 / 3,951 |
| rmp_serde | 0x2159540..0x215aba5 | 6,268 | 5,733 | 5,264 | 5,225 / 5,225 |

Two distinct compiled bodies. Zero raw-equal bodies, two qualified.
9,256 / 10,104 bytes agree raw and all 9,176 fixed bytes agree.
These are serde 1.0.229 VariantDeserializer::struct_variant
instantiations. Allocate both to the action-wire shard with dependency
credit only. No helper registrations.

[build.sh](build.sh) copies the existing locked
[family B probe](../RE-002-node115-serde-family-b/harness/), retains
the [buffered decimal substitutions](../RE-005-action-buffered-2097210/)
and adds YY(Option of ValidatorL1VoteAction) to its small VoteGlobal
enum. This instantiates the owned Content path in both builds. The
control removes only deny_unknown_fields from that enum's payload type
ValidatorL1VoteAction. In the permissive builds each parent calls
visit_str twice and visit_byte_buf once. The matching parents each call
visit_str twice and visit_bytes twice. Neither control is aligned,
padded or registered. This supports rejection of unrecognized field
names by this variant. The artificial outer enum does not establish
the node's complete enum definition or wire behavior for other variants.

## Evidence

[aqav2.py](aqav2.py) selects the compiled function by the symbol
and its exact expectation before comparing its size. It retains
the full object bodies in [bodies.bin](bodies.bin) and the masks,
referents, helper results and unwind bytes in
[comparison.json](comparison.json). The raw log is [offline.log](offline.log).
Relative offsets below start at the four-byte displacement.

* JSON +303 and MessagePack +302 select 0x642c038, with RELATIVE
  addend 0x5e8ea5 and length 65. Both record the field bound
  "field index 0 <= i < 5" twice. The keys token, technicalStaker,
  treasuryStaker, treasuryEvmAddress and evmRebalanceContract agree.
  A same-length descriptor claiming four elements fails.
* JSON has 44 PC32, 45 PLT32 and 16 GOTPCREL fields. MessagePack
  has 57, 52 and 18 respectively. Each body has a 15-entry table
  and three five-entry tables. Split the compiled table section
  at the incoming relocation addends plus four. Check all 60
  signed target entries relative to the actual subtable bases.
  Changing the last entry fails for each table. The final four
  bytes of each function are relocated. Flipping the preceding
  fixed byte at +4366 or +5728 fails, as does a first-byte flip.
* Both parents have 84-byte FDE records and 225-byte LSDAs. The
  placed FDE, CIE and LSDA bytes match in each case. JSON +964
  and +1795 select 0x2120f20. MessagePack +960 and +1869 select
  0x2120430. The object symbols identify the Unvalidated token
  field at all four sites. The Address and User adapters are
  distinct. Each is called four times per parent.

| Field or cleanup | JSON target | MessagePack target |
| --- | --- | --- |
| User | 0x21224d0 | 0x211f110 |
| Address | 0x2122e30 | 0x2125310 |
| ValidatorL1VoteAction drop | 0x21db7e0 | 0x21db7e0 |
| MapDeserializer end | 0x21def40 | 0x21defe0 |

In the first strict build, of the 97 PLT32 references, 27 JSON and 43 MessagePack references
stay within [0x1400000,0x2624460). Resolve their actual definitions
by section and symbol or unique external definition. All nine JSON
callee bodies and ten of eleven MessagePack bodies agree outside
relocations. Two MessagePack calls reach the 423-byte 0x2120430
but the selected object is 302 bytes. The earlier
[newtype census](../RE-002-node115-deps-wave-newtypes/) has a 423-byte
shape. Substituting it would lose the current caller binding.
The 182-byte map end at 0x21defe0 agrees on code and LSDA but its
object FDE includes four extra padding bytes. The other compared
callee frames agree. Counts by mode include shared definitions.

### A second use of usize

The index build adds one out-of-line consumer of usize through
ContentDeserializer with MessagePack errors and keeps its address
in the probe. The comparison still starts at 0x2159540. All parent
bytes, fields, edges and referents remain the same. The definition
selected at +960 and +1869 is now 423 bytes and has the same SHA-256
as the earlier census. All 391 fixed bytes match, with 391 raw bytes
equal. The FDE and LSDA agree. The extra four bytes at the end of the
map helper FDE disappear and its 64-byte record matches exactly.
All eleven in-lane direct MessagePack callees therefore agree on
code outside relocations and on placed unwind records in one build.

This isolates a further difference. The token adapter now calls
the integer reader at 0x1fefb90 through +88, +119 and +150. The
compiled calls all select the same usize visitor. It measures
610 bytes against 595 in the node. The adapter's four sdallocx
fields select 0x64df4a0 and +419 selects the resume PLT entry.
The code change is consistent with outlining the shared integer
reader. It does not prove the source-level integer type or the
existence of the probe consumer in the node.

The build checks both parents' PC32 references with referents.py.
The stored body replay checks 62 literal, string and switch references.
For the remaining fields, distinguish recorded addresses from body
comparisons. Function references, vtables and Rust source locations
need the object pass. Only the source suffix and line and column
are required for the two serde locations in each parent. The two
field visitors in each mode, vtable methods and several other direct
and GOT targets are outside this lane. The full data graph, transitive
callee closure, final link and runtime behavior stay open.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, GNU
binutils 2.42 and cargo +1.95.0 with rustc 59807616e. The script
uses 16 codegen units, ThinLTO, overflow checks, v0 symbols,
save-temps, locked offline dependencies and up to five jobs.
Only the final harness link is suppressed. The comparator reads
post-ThinLTO objects and the pinned ELF.

~~~sh
p=research/work-items/RE-005-action-modify-aqav2-214fe50
bash "$p/build.sh" work/aq-a
bash "$p/build.sh" work/aq-b
bash "$p/build.sh" work/aq-control permissive
bash "$p/build.sh" work/aq-index-a index
bash "$p/build.sh" work/aq-index-b index
python3 -B "$p/aqav2.py" --objects work/aq-a --control work/aq-control --index work/aq-index-a
python3 -B "$p/aqav2.py" --objects work/aq-b --index work/aq-index-b
python3 -B "$p/aqav2.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

To regenerate, add --write to the first object comparison and
recheck with the second. Run aqav2.py --register to invoke the
existing decoder-layout registration routine, then make catalogue.

### Identifying the token integer visitor at 0x1fefb90

The MessagePack token adapter calls an owned Content reader with the
**usize** visitor. A second reader in the same build uses the **u64**
visitor. They have identical 595-byte object bodies, masks, placed
unwind records and local direct callees. Both symbols say
deserialize_u64. The compiled call bindings and Expected vtable
distinguish them. The [newtype census](../RE-002-node115-deps-wave-newtypes/)
already registers this complete FDE as a foundation dependency by
shape. Its body SHA-256 is faa2a29a036b88f3e1bdc5602d9720f875a7e600b5e78755c45fd7207cf62a6d.
No new window, credit or gate change.

[integer.py](integer.py) starts at the same variant, requires the same
parent body and operands, and follows both object relocations to the
same adapter. All three adapter calls select the usize instantiation.
[integer.log](integer.log) retains the object code, field offsets and
kinds, target destinations, method bodies and placed unwind records.
The addresses below are ELF VAs on the node #115 digest above.
All nine rows agree outside recorded four-byte relocations. None is
raw equal. Count the reader once, excluding the u64 control.

| Role | VA | FDE extent in bytes | Raw equal | Fixed equal | Placed FDE / LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| Token | 0x2120430 | 423 | 391 | 391 | 76 / 25 |
| Integer | 0x1fefb90 | 595 | 494 | 487 | 60 / 41 |
| Error custom | 0x18be120 | 154 | 138 | 138 | 60 / 0 |
| Content drop | 0x21d8eb0 | 445 | 391 | 385 | 104 / 61 |
| Invalid type | 0x21df0a0 | 154 | 119 | 118 | 76 / 29 |
| Unexpected value | 0x21dee30 | 258 | 254 | 254 | 20 / 0 |
| JSON token | 0x2120f20 | 208 | 176 | 176 | 64 / 22 |
| JSON visitor | 0x1fefa20 | 354 | 297 | 294 | 56 / 37 |
| JSON invalid type | 0x21df140 | 100 | 76 | 76 | 64 / 25 |
| Total | | 2,691 | 2,336 | 2,319 | |

At +7 the reader loads the tag, decrements it and compares unsigned
against seven. Tags 1 through 8 select table 0x5db91c. The object
relocations give offsets 37, 292, 161, 169, 46, 298, 409 and 178
for unsigned then signed 8, 16, 32 and 64-bit loads. Tags 0 and 9 go
to invalid_type through the branch to +441. The signed loads reject
negative values and send them to custom with the same 31-byte format
at 0x446a6b. Zero and the largest unsigned 64-bit value reach +418
without narrowing. These are internal Content tags, independent of raw
MessagePack marker values. The replay rejects a change to the last
table entry and fixed-byte changes at +7 and +589.

At +86, +217, +334, +444 and +492 the target uses vtable 0x642b078.
The object header has null drop, zero size and alignment one. Slot
+24 has an absolute relocation to the visitor's Expected::fmt. In
the node its RELATIVE addend is 0x26a1c00. Compare its 25 bytes as a
referent, masking only the four-byte displacement at +14. It selects
0x94518f and passes length five, matching the compiled usize string.
The u64 control instead passes length three and selects a different
string. This agrees with serde_core 1.0.229 src/de/impls.rs, where
both integer visitors use deserialize_u64.

The out-of-range path at 0x21df0a0 saves the Expected pair from
rdx and rcx in r15 and r14. It calls 0x21dee30 at displacement +34,
then stores the pair at stack offsets +8 and +16. The two Display
arguments use the Unexpected result and this saved pair. The 30-byte
format at 0x44f07a says invalid type. Both drop sites and the custom
error call resolve to the same object definitions as in the integer
reader. The single relocation at 0x21dee30 +6 selects table 0x5e504c.
All 22 entries match their signed displacements. Tags 16 and 17
share offset +19. The last entry is checked with a one-bit control.

The complete in-lane PLT32 callee set of this reader agrees including
placed CIE, FDE and LSDA. The other reader operands identify the
Expected and Unexpected display routines, panic_in_cleanup and
_Unwind_Resume by object symbols and target addresses. Their bodies,
dynamic binding, transitive data and unwind closure are outside this
comparison. The target formatter is outside the lane and is checked
only to resolve this vtable. The parent enum and probe consumers
remain partial. The 610-byte index build remains a negative control.

The strict JSON path independently confirms the scalar. Follow
0x214fe50 +964 and +1795 to 0x2120f20, then +74, +103 and +113 to
0x1fefa20. The compiled Token visitor consumes the integer directly.
Its switch at 0x5db8fc has eight entries. All five Expected references
(+78, +139, +196, +254 and +295) again select 0x642b078, with the same
method and literal. The four negative branches use invalid_value
through 0x64e0910. The default path uses 0x21df140 and invalid_type
through 0x64e0900. Check the GOT addends to 0x5c54c30 and 0x5c54bd0
respectively. Those two implementations are outside the lane.
Both formats reproduce 0x21dee30 and 0x21d8eb0, counted once each.

The integer build uses N(usize) inside the strict probe's small
VoteGlobal instead of the address-taken read_index function. This
retains the 423-byte adapter and eliminates the four padding bytes
at 0x21defe0. In this one build all eleven in-lane MessagePack
direct callees still agree, including unwind, and the integer reader
now agrees as well. This does not recover the original crate partition.
Next distinguish the shared User and CSigner newtype readers through
the two VoteJail callers at 0x2186290 and 0x218bdf0.

From the repository root with the toolchain and offline layout above,
reuse the two strict JSON builds from the earlier commands and make
two fresh integer builds. Both runs reproduce integer.log.

~~~sh
p=research/work-items/RE-005-action-modify-aqav2-214fe50
for n in a b; do
  bash "$p/build.sh" "work/integer-$n" integer
  python3 -B "$p/integer.py" "work/integer-$n" "work/aq-$n" >"work/integer-$n.log"
  cmp "$p/integer.log" "work/integer-$n.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~
