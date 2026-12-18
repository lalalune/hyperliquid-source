# RE-005 #3912 · Compact TemplateInstance JSON at 0x50cb970

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d2ff5b99dd. All addresses are ELF VAs. Static analysis only.

## Evidence

The .text FDE [0x50cb970, 0x50cbd37) has two direct calls from
0x502fb60 at 0x502fba1 and 0x502fbe3. A third at 0x50c5d61 belongs to
the [OutcomeDeployOperation writer](../RE-010-node115-action-wire-owned-inventory/)
at 0x50c5a90. The function emits braces, an escaped id string, and
keywordToValue. It passes a stack iterator at rsp+8 to 0x5045cf0 at
0x50cbb8c. A nonzero return branches to the exit at 0x50cbbb2 and
skips the closing brace. The tag-2 path at 0x50cbb28 scales the two
slice offsets by 48. These observations fit the Text pair store and
[TemplateInstance](../../../src/node115-alt-trading-action-serialize/src/outcome.rs).
The source name, wrapper types and original compiler partition are inferred.

## Implementation and comparison

[probe.rs](probe.rs) specializes compact serialization to a vector writer
and delegates the L1Map iterator to collect_seq. [vec.rs](vec.rs) uses the
vendored escape loop with a fresh stateless CompactFormatter. The private
build copies retain the RE-010 harness lock. They force inline hints for
String, serialize_entry, serialize_key, serialize_value, serialize_field
and format_escaped_str. The generic escape helper stays out of line.
A non-generic version in the library instead produces three indirect
calls with GOTPCREL fields and a 970-byte body. [offline.log](offline.log)
records the rejected extent and all three instruction pairs.

Two clean builds agree on the entire STT_FUNC object, relocations, helper
records and unwind programs. [bodies.bin](bodies.bin) preserves unplaced
compiler bytes. Of 967 bytes, 910 agree raw and all 899 outside the
17 four-byte fields agree. One relocation-qualified function, zero
raw-equal functions. [census.json](census.json) keeps each operand.
No masks beyond the object's two PC32 and fifteen PLT32 fields.
CIE and CFI instructions match without absolute FDE placement. Neither
side has an LSDA.

[census.py](census.py) withholds the whole target twice with 00 and ff.
It resolves both keys and the three call targets from the priced sibling
at 0x50c9430. Destination minus field VA minus four predicts the linked
bytes as a diagnostic only. Moving any destination by one, corrupting
either endpoint, omitting the first field or changing the length fails.
The escape helper at 0x50a3510 agrees outside relocations in this build.
Independent RE-002 linked witnesses cover escape and reserve. The same
build gives 127 versus 142 bytes for reserve and 1,516 versus 1,716 for
collect_seq. No helper or twin credit. No indirect calls or vtable fields
in this writer. Joint helper compilation, pair element semantics, complete
data and linker layout and the parent writer remain open. No gate change.
Next compare 0x5045cf0 against the inline pair loop in the compact build.

## Reproduce

From the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Python 3.12 and GNU binutils 2.42. Locked offline ThinLTO release,
overflow checks, 13 dependency units and two binary units. Only compile
and inspect the outputs. No captured or probe executable is run.

```sh
d=research/work-items/RE-005-template-instance-50cb970
bash "$d/build.sh" work/ins14a
bash "$d/build.sh" work/ins14b
bash "$d/build.sh" work/ins14control control
python3 -B "$d/census.py" --builds work/ins14a work/ins14b > work/instance.log
python3 -B "$d/control.py" work/ins14control >> work/instance.log
diff -u "$d/offline.log" work/instance.log
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

For initial registration add `--write --register` to the two-build census
and run `make catalogue`. The registrar prints one additional status line.
