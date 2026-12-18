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
Next compare the 610-byte integer helper with the 595-byte
newtype census candidate, checking the return ABI and the
expected-value vtable before inferring a scalar type.
