# RE-001 #3929 · Action reader tables and local case offsets

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e58ad0fd68. Action-wire and foundation. Can one pair of
[reader builds](../RE-005-i3912-rmp-action-input/) place the dispatch
tables of four registered readers, including the two indistinguishable
unlinked bodies, and their smaller companion switches?

## Observations

ELF VAs, data VA equals file offset. The four consecutive 368-byte
sections end at 0x79a7fc exclusive. Each has 92 distinct destinations.
The last two columns give E8 destinations from the arms at zero-based
indices 27 and 79. Each call opcode is eight bytes into its arm.

| Function | Data | LEA offset | First call destination | 27 | 79 |
| --- | --- | ---: | --- | --- | --- |
| 0x36b6980 | 0x79a23c | 251 | 0x32a6050 | 0x3b5c2e0 | 0x3b5e6b0 |
| 0x36b8c90 | 0x79a3ac | 147 | 0x3960480 | 0x3b5bf90 | 0x3b5e360 |
| 0x36baef0 | 0x79a51c | 246 | 0x3962b50 | 0x3b5c2e0 | 0x3b5e6b0 |
| 0x36bd1f0 | 0x79a68c | 246 | 0x3b6a760 | 0x3b5c2e0 | 0x3b5e6b0 |

The first row's function-relative case offsets exceed the third's
by five in every slot. The last pair share a compiler code hash and
all local offsets. The function starts differ by 8,960 and the table
starts by 368. The placed words therefore differ by 8,592 throughout.
Swapping the two outlined arms fails the independent call checks
even though both destinations remain local instruction starts.

The [outlined reader analysis](../RE-005-i3912-action-decode-outlined/)
attributes those arms to SpotDeploy and UserOutcome. This comparison
reuses a ContentDeserializer code shape for both 8,959-byte windows.
The distinct first calls at operand +84 distinguish the actual consumers.
The current input probe also produced an 8,970-byte Action symbol, which
was excluded. No assertion that the ActionByte callee or every reader
instantiation was independently reproduced follows from the table match.

The [records](records.json) include exact function bounds by start
and length, instruction encodings, symbol names with legacy hash
suffixes removed, and every table base. Six 741-byte and four 479-byte
Mode visitors each reference five cases. OutcomeDeployOperation drop
has 12 entries reaching ten targets. Five serde struct_variant functions
each reference 30 words with four bases at +0, +60, +80 and +100.
Using the section base throughout misdirects 75 entries. The latter
600 bytes retain vendored-crates attribution, 480 in action-wire and
120 in foundation. The remaining 1,720 bytes are action-wire.

## Implementation and comparison

[Replay](readers.py) compares complete symbols with the registered
FDEs using the [decoder comparator](../RE-001-node115-decoder-switch-rodata/tables.py).
All 20 unlinked code digests agree directly. The code check against
the ELF permits only four-byte relocation fields of types 2, 4, 9,
41 and 42. LEAs supply data VAs. Each data PC32 uses the consumer VA
plus local symbol offset plus addend minus cell VA. Every resolved
destination must be a local Capstone and GNU objdump instruction.
All [2,320 placed bytes](linked.bin) agree without data masks.
Shifts by either sign of four and bit flips at first, middle and final
bytes fail for every section. The [log](offline.log) covers 580 cells,
35 references and 20 disjoint sections from eight compiler code hashes.

## Reproduce

Repository root, Linux x86-64, Python 3.12, Capstone 5, GNU binutils 2.42,
rustc and Cargo 1.95.0. The [build](build.sh) runs the existing locked
offline probe with 16 codegen units, ThinLTO, overflow checks and saved
objects. It aliases main and imported units for the scanner. Two fresh
builds agree. For initial registration add `--discover --register`
to the first replay and run `make catalogue`.

```sh
p=research/work-items/RE-001-node115-action-reader-rodata
for out in work/action-tables-a work/action-tables-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/readers.py" "$out" >"$out/check.log"
    cmp "$out/check.log" "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Static evidence only. No code, independent layout, helper, vtable,
unwind, runtime or gate credit. Next check the two bases of the JSON
reader at 0x79a7fc against its own compiled symbol.
