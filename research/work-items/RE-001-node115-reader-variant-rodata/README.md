# RE-001 #3929 · MessagePack and serde switch variants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane, harnesses at 8601f56194. Do equal lengths and base
offsets identify interchangeable Rust dispatch tables?

## Evidence

Four rmp-serde `any_inner` compiler bodies each refer to a 972-byte
section, with bases at offsets 0 and 900. Each has 26 distinct local
destinations. Even after removing the code and data VAs, **704 of 729**
destinations in the other three layouts differ from the first.
Within each row all three placements agree on every local destination.

| First consumer VA | Code bytes | Three .rodata VAs | Different local offsets vs first row |
| --- | ---: | --- | ---: |
| 0x19f0b60 | 1975 | 0x511a38, 0x68775c, 0x860554 | 0 |
| 0x1bae290 | 2236 | 0x5988e8, 0x6f7124, 0x8690b0 | 243 |
| 0x1bd9a40 | 2038 | 0x5a7dd0, 0x6a7cb4, 0x8a0fe4 | 218 |
| 0x1c4bf10 | 2785 | 0x5c5d8c, 0x6d5068, 0x8c3788 | 243 |

At 0x19f0b60 +132, `48 8d 0d 4d 0e b2 fe` references 0x511a38.
The first signed word `bd f1 4d 01` reaches 0x19f0bf5. In the
vote tracker model, 0x1b8fc60 +171 selects 0x58f2b4. Its first
word `68 0a 60 01` reaches 0x1b8fd1c. That 1,960-byte section
and its copies at 0x6858c4 and 0x849444 have five bases at offsets
0, 900, 972, 1872 and 1940. The 68-byte field visitors use separate
inputs at 0x4ac868, 0x655910 and 0x7f26c0. The BugAlertAck model at
0x14aeeb0 uses three bases in 1,872 bytes at 0x45fad0. Even the
92-byte serde identifier input at 0x5e0f98 has three bases, referenced
in code order 0, 76, 60. Subtable boundaries follow data order.

All addresses are static ELF VAs. Here .rodata VAs equal file offsets.
[Records](records.json) give the 64 whole input extents, compiler symbols
and body hashes and each LEA as instruction offset, base offset and hex.
[Linked bytes](linked.bin) follow ascending VA order. Harness names
describe compatible instantiations. The original generic types and
source names remain inferred.

## Comparison

[Replay](variants.py) uses the [decoder comparator](../RE-001-node115-decoder-switch-rodata/tables.py).
Each compiled symbol fills one code section and matches a registered
FDE extent. Only zero four-byte relocation operands of types 2, 4, 9,
41 and 42 can differ. Of 64 registered sources, 33 match the compiler
hash directly. For 31, replay checks 144 previously filled operands
against #115 and undoes those fields in memory using the new object
relocations. The resulting compiler bodies must match byte for byte.

All PC32 LEAs to one input must imply one aligned base. Every zero
word has a local PC32 relocation. The linked word is the function VA
plus symbol offset and addend minus cell VA. Adding the current base
must reach a local instruction in both Capstone and GNU objdump.
There are 98 references and 5,696 raw-equal cells with no data masks.
Using just the section base changes 1,358 destinations. Reusing the
first placement for another copy fails at all 3,210 cells tested.
Both four-byte shifts and first, middle and last one-bit corruptions
fail for each input. See [offline log](offline.log).

The disjoint total is 22,784 bytes including 14,144 foundation
dependency bytes. Ownership follows the registered code windows.
No credit for code, external calls, independent placement, vtables,
unwind or any acceptance gate. Next investigate whether other
reader variants can share a layout despite different inlining.

## Reproduce

Run from repository root on Linux x86-64 with cached locked dependencies,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7
and GNU binutils 2.42. [Build](build.sh) uses the RE-008 state and misc
harnesses, then RE-002 alloy_codecs with 4, 8 and 64 codegen units.
These are probe profiles. No captured binary runs. Initial discovery
used `--discover --register` after fee-switch registration.

```sh
q=research/work-items/RE-001-node115-reader-variant-rodata
for out in work/variants-a work/variants-b; do
    bash "$q/build.sh" "$out"
    python3 -B "$q/variants.py" "$out" > "$out/replay"
    cmp "$out/replay" "$q/offline.log"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
