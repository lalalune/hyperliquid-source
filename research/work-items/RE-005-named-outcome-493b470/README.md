# RE-005 #3912 · TemplateId in named outcome instances at 0x493b470

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9a8b13e0d1. One action-wire dependency FDE for rmp-serde
1.3.0. No caller, helper, first-party, twin or gate credit.

## Observations

The OutcomeDeployOperation reader at 0x49c9410 calls 0x493b470 at
0x49c96bc and 0x49ca6cc. The vector visitor at 0x58cc440 calls it at
0x58cc51b. All three corresponding relocations select the same any_inner
symbol in the compiled direct harness. Both entire parent bodies qualify
in this build. A seven-byte Deserialize implementation for
UnvalidatedNamedOutcomeTemplateInstance also points to that symbol.

The [object](bodies.bin) matches the full .text FDE [0x493b470, 0x493d23e)
at 7,259 of 7,630 positions raw and all 7,242 positions outside 97
four-byte relocation fields. The linked symbol length agrees. CFI and
the 176-byte LSDA at 0x35beb0 match. The CIE comparison excludes the
four-byte personality reference. See the [record](census.json) for the
frame, displacements, symbols and per-reference checks.

Four table references at +138, +200, +467 and +770 select 225, 18,
225 and 18 entries. Their addends are -4, 896, 968 and 1868. All
486 offsets resolve to the compiled instruction boundaries. The ten byte
strings include id, keywordToValue and missing and duplicate field
formats. Both field-name list operands also resolve. In both branches
0x493babf and 0x493be6c load the ten bytes TemplateId from 0x929a26.
The calls at 0x493bac6 and 0x493be83 target 0x479b240. The [replay](census.py)
requires both referenced deserializers to qualify over all 579 bytes.

Of 61 symbol references, 30 resolve to qualifying bodies in this build,
29 use independent linked or compiled witnesses, and two resolve to the
unwind import through the PLT. For the 20 other data operands the replay
checks source lines and columns in decode.rs, the short-read error and
the 16-byte, alignment-eight vtable layout at 0x64978f8. Its method
slot points to 0x5c4f180 with a separate linked witness. Source path
prefixes differ. The local vtable method's own equivalence, deeper
relocations, personality routine and whole ELF remain open.

## Inference and controls

The [build](build.sh) changes just the named instance id in a scratch
copy of the RE-010 reader. TemplateId wrapping String reproduces both
the reader and the newtype decoder. Wrapping UnvalidatedString or
UnvalidatedCollection of String in TemplateId still reproduces the
outer reader, but the nested bodies grow to 966 and 905 bytes. This
distinguishes the three candidates. It does not identify other fields
with similar names or prove the original type declaration.

The [log](offline.log) compares two independent target directories,
the stock reader and both nested alternatives. It checks off-by-one
lengths, one corruption per byte including displacement destinations,
each omitted relocation and one shifted destination per switch entry.

## Reproduce

From the repository root with a fresh directory, Linux x86-64, rustc
1.95.0, LLVM 22.1.2, GNU nm 2.42, Python 3.12.3 and Capstone. Locked
offline release ThinLTO with overflow checks and 16 codegen units.
The captured node and linked probes are never executed.

```sh
p=research/work-items/RE-005-named-outcome-493b470
bash "$p/build.sh" work/aw71/named
python3 -B "$p/census.py" work/aw71/named > work/aw71/named/replay
diff -u "$p/offline.log" work/aw71/named/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use --write --register on the census command and run make catalogue
to regenerate the evidence and registration.
