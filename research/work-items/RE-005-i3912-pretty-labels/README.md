# RE-005 #3912 · CreateSubAccount pretty JSON

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c6cd5e6279. Static ELF analysis and offline compilation only.
Can the string writer and the inline pretty object terminator both be
recovered for CreateSubAccount, including the empty-indent branch?

## Evidence

The Action dispatcher FDE at 0x36aef70 calls 0x46d3550 at 0x36b0830.
The preceding block advances the payload by eight and builds the four
pointer/length pairs for Action, CreateSubAccount, type and createSubAccount.
The callee references CreateSubAccountAction and name. It passes the
payload's pointer and length at +8 and +16 to 0x46708b0 between quote
writes. At offset 339 the zero indentation width branch skips the copy
loop and reaches the length store at +439. Depth zero after decrement
instead branches to +443. The indirect call at +392 uses rbp loaded
through the memcpy slot at 0x64df508. The GLOB_DAT relocations reference
memcpy in both images. The census checks this and the six reserve sites.
No vtable dispatch is evident here.

| Role | Call VA | Complete .text FDE, exclusive end | Raw equal | Outside relocations |
| --- | --- | --- | ---: | ---: |
| Rebuild | 0x36b0830 | 0x46d3550..0x46d382f | 666/735 | 663/663 |
| Control | 0x36b0cb3 | 0x46cb560..0x46cb83f | 666/735 | 663/663 |

The control binds SetDisplayName, setDisplayName, SetDisplayNameAction
and displayName. Its object body agrees with the 735 bytes at offset
5191 in RE-005-i3912-alt-serializers-layouts/bodies.bin. The two object
bodies differ. Both are already registered.
The differing-callee copy node115-dcopy-46d3550 from d1027405f6 uses
0x46cd0c0 and leaves its concrete type open. The differing operands
at +0x14 and +0x68 here resolve to CreateSubAccountAction and name.
The compiled payload and caller checks supply independent type evidence.
Neither window receives new registration or byte credit.

## Implementation and comparison

driver.rs models the field as a String newtype. The type and optimization
choices are inferences. The companion variants control code generation.
The locked RE-010 harness supplies dependencies. profile.py specializes
a scratch copy of serde_json 1.0.154 to borrowed writers, forwarding
the inner writer for string formatting and object termination. It
outlines the map key, escaped contents and syntax error, moves the
formatter argument after the string, and requests inlining for the
map entry, value, field, end and string wrappers. The explicit map
entry implementation shifts the ser.rs panic locations from 664:42
and 2032:9 to 672:42 and 2040:9. The file name lengths also differ.
No target bytes enter compilation.

With rustc 1.95.0, ThinLTO, three codegen units, optimization level
3 and overflow checks, two builds produce identical excerpts and census
records. Replacing tri! with ? at the indentation write yields both
735-byte extents. Keeping tri! yields two 731-byte bodies, each missing
the empty-indent store. This tests code generation. It does not establish
which syntax the original source used. Comparison rejects truncation and
each off-mask one-bit change. Each masked flip changes its resolved address.

The CreateSubAccount comparison qualifies outside relocations. All 663 bytes outside 18 four-byte RELA operands (PC32, PLT32,
GOTPCREL with addend -4) agree in the object and linked code. bodies.bin
contains the object bytes. census.json retains the differences, bindings,
FDEs and negative controls. The CIE and FDE range and program agree
excluding CIE distance and initial PC. No arm LSDA.

The reserve helper at 0x43bd910 and panics at 0x1680e60 and 0x1681e40
agree outside relocations with equal CFI. Syntax at 0x5c54800 agrees
outside relocations with exception metadata open. Three lengths differ
(compiled/target) at 0x471ba50 (832/784), 0x4713ba0 (522/520) and
0x46708b0 (554/552). No credit for helpers. External implementation,
nested calls, data placement, runtime behavior and identity remain open.
No gate change. Next isolate the two-byte string escaping discrepancy.

## Reproduce

From repository root with fresh build directories. offline.log includes
both builds from work/new14 and the census output. Neither executable runs.

```sh
d=research/work-items/RE-005-i3912-pretty-labels
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/labels14a
bash "$d/build.sh" work/labels14b
python3 -B "$d/census.py" --builds work/labels14a work/labels14b
python3 -B "$d/census.py"
python3 tools/byte_window_overlaps.py
```
