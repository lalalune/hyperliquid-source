# RE-005 #3912 · Action byte visitor at 0x2bd8480

Component action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference def114e978. Which input accounts for the 9,011-byte reader
alongside the registered 9,014-byte MessagePack reader at 0x2bd6140?

## Evidence

Addresses are ELF VAs. FDE 0xd855d4 covers [0x2bd8480, 0x2bda7b3).
In 0x18138b0 the bytes 41 0f b6 75 00 at 0x1813969 zero-extend a
byte into esi. The E8 at 0x1813973 calls this reader, which moves
esi to edx at 0x2bd848a. Its first E8 at 0x2bd84d5 calls 0x21d1c80
with the visitor in rsi. At +8 the helper zero-extends dl into eax
and at +16 it stores the unsigned unexpected-value tag 1.

The unchanged Action derive from src/node115-alt-trading-action-deserialize
with serde::de::value::U8Deserializer and rmp_serde::decode::Error
reproduces this argument order and calls Visitor::visit_u8. The
119-byte visitor and its four support functions match outside object
relocations. The Expected vtable at 0x642af38 gives size 32, alignment
8 and a relocated method at 0x21d5f00. The Unexpected formatter via
0x64dfed0 resolves to 0x5c4f380. The other formatter is 0x2d49fb0,
the invalid-type format is at 0x44f07a and Error::custom is 0x18be120.
The visitor rejects a scalar byte. The dispatch code retained after
the call does not establish that a byte can select an Action. The
original concrete deserializer and enclosing input type are inferred.

## Implementation and comparison

The two builds reproduce bodies.bin and comparison.json. One new
Action FDE, 7,877/9,011 bytes equal raw and 7,875/7,875 equal after
excluding exactly 284 four-byte object relocations with addend -4.
CIE and CFI agree under the existing comparator, no LSDA. The 183
PC32 references include 94 byte literals, 88 string slices and the
92-entry table at 0x609d90. The eight GOTPCREL calls reference the
memcpy slot 0x64df508. Of 93 PLT32 calls, 71 reach helpers matching
outside their own relocation fields with no detected data conflict.
The 22 extent differences, site offsets, symbol names and hashes are
in comparison.json. These counts describe sites. No helper or twin
credit. Final placement, transitive dependencies and complete identity
remain open. No gate change.

Three other Action instances in the same objects have lengths 9,014
(any_inner), 9,009 (ContentDeserializer) and 121 (custom error call).
None fits this FDE. The replay rejects a shortened body, fixed-byte
changes at both ends and inside the body, swapped slots 27 and 79
and case changes to SpotDeployAction and UserOutcomeAction.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and Cargo 1.95.0.
Run from repository root. The MIT probe adapts the slice and element
inputs from RE-005-i3912-rmp-action-input. build.sh uses the locked
RE-010-alt-action-deserializers dependencies offline and rebuilds
the unchanged action sources with 16 codegen units, opt-level 3,
overflow checks, embedded bitcode and ThinLTO on the harness.
Only static comparisons, no captured executable or probe run.

```sh
p=research/work-items/RE-005-i3912-action-u8
bash "$p/build.sh" work/clean71 work/deps71
bash "$p/build.sh" work/clean71b work/deps71b
python3 -B "$p/check.py" --build work/clean71
python3 -B "$p/check.py" --build work/clean71b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write on the first comparison to regenerate, then --register
and make catalogue on a tree without this registration. Next compare
the different byte-visitor calling convention at 0x36bd1f0 and its
120-byte helper under the same standard Serde input.
