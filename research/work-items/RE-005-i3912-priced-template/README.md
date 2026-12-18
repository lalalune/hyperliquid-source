# RE-005 #3912 · PricedTemplateInstance MessagePack writers

Component action-wire, Linux x86-64 node #115. ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference e8398345f8. Can the two caller-only rows in the
[owned inventory](../RE-010-node115-action-wire-owned-inventory/candidates.tsv)
be identified through both uses of the same template instance?

## Evidence

| OutcomeDeployOperation FDE | Standalone call | Question field call | Writer FDE |
| --- | --- | --- | --- |
| 0x2901c80..0x2902a59 | 0x2901ee9 | 0x290242f | 0x2907e80..0x290813a |
| 0x2902a60..0x29032c2 | 0x2902c87 | 0x2903236 | 0x2908140..0x29082c1 |

All ranges are half open, from .eh_frame. The first routes load
`registerStandaloneOutcomeFromTemplate` at 0x5ff36c. The others load
`questionTemplateInstance` at 0x5ff248. Each pair calls one writer.
The object check starts at OutcomeDeployAction, requires both child
relocations to name the same PricedTemplateInstance serializer and
compares the full operation writer including its literal and table
references. The two callers have 3195/3545 and 1833/2146 raw bytes
equal and no differences outside relocations. Neither is credited here.
CIE and CFI match for these four FDEs and both collection helpers. None has an LSDA.

In map mode, the keys are id, keywordToValue and deployerFeeScale.
The longer copy embeds id at +114 and overlaps the two eight-byte
pieces at +232 and +217 to write the middle key. The shorter one
references all three keys in .rodata. Both compute the map address as
payload +48 (0x2907f20 and 0x2908215) and pass the 21-byte newtype
name UnvalidatedCollection at 0x5eebc4. The call sites are 0x2907f8e
and 0x290822d. These data and the two call paths support attribution
to the priced instance, independently of similarly sized siblings.

## Implementation and comparison

[build.sh](build.sh) uses the MIT serializer in
src/node115-alt-trading-action-serialize and the locked RE-010 rmp
0.8.14 harness. An isolated source copy uses the keyword types
from the [decoder model](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs).
UnvalidatedKeyword wraps UnvalidatedString. UnvalidatedKeywordToValue
wraps an UnvalidatedMap from that keyword to UnvalidatedString.
Template uses the tuple struct name pair as in the
[registration comparison](../RE-005-i3912-registration-template/).
These are compatible source choices. Exact original Rust types and
compiler settings remain unknown. The plain control keeps the name
pair but uses the original UnvalidatedCollection of L1Map with Text
keys and values. Both writers lose the collection name operand and
exceed the target extent. A separate trial with an outlined wrapper
matched the writers but introduced five-byte jumps before the map
helpers. The derived build here has direct calls at both sites.

| VA | Length | Plain control | Raw equal | Equal outside relocations | Direct helpers matched |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2907e80 | 698 | 871 | 650 | 650/650 | 8/10 |
| 0x2908140 | 385 | 566 | 337 | 337/337 | 3/8 |

[bodies.bin](bodies.bin) contains both complete object bodies.
[comparison.json](comparison.json) retains raw differing offsets,
hashes, unwind programs, relocations and destinations. Each writer
has 12 four-byte relocations with addend -4. The first has ten PLT32
calls and two PC32 strings, the second eight calls and four strings.
Both collection name relocations reference an external symbol.
The checker resolves it to the unique 21-byte definition across
the ELF objects. The numeric .llvm suffix of this anonymous symbol
changed with the build directory in a trial. Resolution uses the full
name within each build. Only the stored label drops the suffix.
All six strings agree. The checker rejects a one-byte truncation,
changes at either boundary, a changed call opcode and altered literal
contents. Two windows qualify outside relocations and zero are raw
matches. No vtable or table operand occurs in the children.

## Reproduce
The build extracts the serializer at the reference above with git archive.
The later OrderWire change in df04e8870d affects code generation across
the crate. The locked dependencies and harness sources are unchanged.

Run from the repository root on Linux x86-64. [offline.log](offline.log)
records two clean builds, tools and comparison output. Rust 1.95.0,
release ThinLTO with overflow checks. No executable is run from either
the capture or the harness.

```sh
p=research/work-items/RE-005-i3912-priced-template
for n in c d; do
  bash "$p/build.sh" "work/dfresh14$n"
  python3 "$p/check.py" --objects "work/dfresh14$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

Seven reserve calls and both header calls have matching callee bodies
outside relocations. The string writers differ in extent (532 vs 650
and 1270 vs 1184). The collection calls
reach serialize_newtype_struct. Against 0x226b570 and 0x2270cf0 each
helper matches 298/306 raw and all 298 fixed bytes. Both reference
the checked string `expected tuple`. The helpers are cross-checks
only. The next collect_seq calls still differ in size at 0x22402e0
(1018 vs 831) and 0x2223290 (1032 vs 1073). No helper credit,
whole-ELF identity or gate change. Next compare how the sequence
writers serialize the keyword and value pair.
