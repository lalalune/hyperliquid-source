# RE-010 #3912 · TT reference oracle change in pretty JSON

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [#3914 reconstruction](../RE-001-i3914-oracle-pretty-46b4230/)
merged in 39f6ffd4ee4. This checks which action type its 899-byte writer
serves and resolves the entire object against the pinned ELF as data.

The writer 0x28e1150..0x28e1373 gives the literal at 0x5ff960, length 38
and a count of five fields. That literal names UnvalidatedReferenceOracleConfigChange.
The [TT input conversion](../RE-005-i3912-compiled-46c83b0-115/) has the
same layout. [verify.py](verify.py) checks each key load and its field
access in both the named writer and the pretty writer 0x46b4230..0x46b45b3.

| Key | Offset | Named writer | Pretty writer |
| --- | --- | --- | --- |
| m | +42 | 0x28e11a1 | 0x46b42a5 |
| n | +0 | 0x28e11eb | 0x46b431e |
| r | +16 | 0x28e11fe | 0x46b4397 |
| k | +40 | 0x28e1224 | 0x46b4415 |
| c | +41 | 0x28e124a | 0x46b4436 |

The whole field set and representation support action-wire ownership
under R1, probable. The pretty writer has no recovered symbol in the node.
The [original checks](../RE-001-i3914-oracle-pretty-46b4230/verify.py)
trace three direct calls and check the keys, destinations, GOT slots and
panic locations. Its external stand-ins limit the match to this writer.

## Reproduction

Run from the repository root with rustc 1.95.0. Only rebuilt Rust and
static analysis run. The first command repeats the original two builds,
five tests and 795 fixed-byte controls. The second rebuilds again and
compares with the original unlinked object bytes and records.

~~~sh
python3 -B research/work-items/RE-001-i3914-oracle-pretty-46b4230/verify.py
p=research/work-items/RE-010-i3912-oracle-pretty-115
python3 -B "$p/verify.py" | diff - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

The [object](../RE-001-i3914-oracle-pretty-46b4230/bodies.bin) agrees
at 799/899 raw positions, 795/795 outside exactly 26 four-byte RELA
fields. [The log](offline.log) gives the offsets, kinds, addends and
#115 destinations used as S in S+A-P with P the field address. The
[placed body](placed.bin) agrees at 899/899. Each addend increment
breaks equality. The [compiled frame](frame.json) including resolved CIE
and FDE matches with no LSDA. No evidence of independent link layout,
helper equivalence, native execution or component identity is claimed.
