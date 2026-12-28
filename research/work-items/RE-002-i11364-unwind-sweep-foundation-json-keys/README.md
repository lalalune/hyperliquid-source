# RE-001 #3906 and RE-002 #11364 | JSON key and value paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
First comparison at f8074b42a8b43cd96b195c0a25d15393f9deb451.
Repeat build at 7b90a4c6ac7ccc8c83cf6917b0149b03ec6b9279 plus this
packet. Offline compiler objects and static target reads only.

## What distinguishes these map readers?

Each row follows a caller through the map reader, its value accessor and
an inner decoder. The last column is the row constructor. These are
observed ELF virtual addresses. [Replay output](branches.json) includes
the caller sites, linked operands and selected branch instructions.

| Reader | Bytes | Key or key prefix | Value accessor | Inner decoder | Constructor |
| --- | ---: | --- | --- | --- | --- |
| 0x278b290 | 462 | 0x1db9c90 | 0x1dba150 | 0x1f89700 | 0x2dac950 |
| 0x27b5930 | 462 | 0x1db9c90 | 0x1dbd750 | 0x1eecc90 | 0x2da6060 |
| 0x3724830 | 462 | 0x3f47d40 | 0x3f49880 | 0x40c0970 | 0x3cbf110 |
| 0x3741960 | 462 | 0x3f47d40 | 0x3f4a940 | 0x408bb50 | 0x3cbbef0 |
| 0x27bdc40 | 511 | 0x1db9c90 | 0x1dbe340 | 0x1f018a0 | 0x2dab170 |
| 0x3758e60 | 511 | 0x3f47d40 | 0x3f4a180 | 0x4064170 | 0x3cb1ed0 |
| 0x3743370 | 810 | 0x3f479f0 | 0x3f48840 | 0x403fd60 | 0x3cc39c0 |
| 0x3763f50 | 810 | 0x3f479f0 | 0x3f48940 | 0x4018390 | 0x3cb2d50 |
| 0x375a4f0 | 718 | 0x3f479f0 | 0x3f4b960 | 0x3fd60a0 | 0x3cb4390 |

The 462-byte and 511-byte loops first test a 32-bit key result tag
against one, then test the next word for zero. The 107-byte accessor
at 0x1db9c90 and the [188-byte accessor](../RE-001-node115-foundation-date-key-seed/)
at 0x3f47d40 both fit the date model. The former loop tests the value
byte at rsp+0x40 against zero. The latter compares rsp+0x48 with two.
The allocation cleanup multiplies the capacity by 24 or 40 respectively.

The 24-byte rows use slots 0x64e6530 and 0x64e6900, both resolving to
0x43bbf00. In order down the first four rows the slots alternate between
the first and second, then the second and first. Each pair shares one key
accessor while the value accessors differ. All four placements use the
same compiled code and unwind record. The 40-byte rows use 0x64e6950
and 0x43bbc60.

The last three readers first call 0x3f479f0. The [two book readers](../RE-001-node115-foundation-json-book-values/)
then call 0x421a240, use 112-byte rows and reach converters 0x3877250
and 0x3877390 respectively. The string model instead reaches 0x421a9d0.
Each reader addresses the 13-byte duplicate key diagnostic. The static
checks cover selected callers and callees. The compiler type names are
layout witnesses. Identifying every source value type, matching all
callees and establishing Foundation identity remain open.

## Comparison

[Build commands](build.sh) reuse the locked [date map probe](../RE-001-foundation-map-json/)
with LLVM inline threshold 90 and the [reader probe](../RE-001-node115-p06-l1map-readers/)
with its second feature. The replay selects one compiler definition per
model by symbol and length and requires identical [source records](records.json)
across placements. Two independent builds agree. No probe or captured
program ran.

[Placement](replay.py) checks all 108 four-byte ELF fields against
decoded instruction operands, including every growth slot. The earlier
[relocation inventory](../RE-001-node115-agy-foundation-relocation-fields/)
describes 16 resolved fields of 0x3763f50 as PC32. Their branch, GOT
and literal roles determine the corresponding object kinds. Its other
two fields are resume calls at offsets 773 and 800, both targeting
0x63f0a50. All 5,208 bytes compare equal after placement, with no masks.
The [ledger](results.tsv) adds nine six-field unwind matches for existing
code windows. No additional code bytes receive credit.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) on the revisions above. The six packet tests passed. Repository verification stopped at the unrelated EVM RPC digest.
- Proof of change: [Tests](../../../tests/test_foundation_json_keys_115.py) reject crossed slots with the same destination, swapped accessors and converters, altered strides and tags, changed resume operands and corrupt unwind data.
- Runtime logs: [Offline output](offline.log), [raw compiler records](records.json) and [target observations](branches.json).

Run from the root with the pinned offline dependencies.

```sh
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-json-keys
out=$(mktemp -d)
make doctor
make verify
make reproduce
bash "$packet/build.sh" "$out/repeat"
python3 -B "$packet/replay.py" --objects "$out/repeat"
python3 -B "$packet/replay.py"
python3 -B -m unittest -v tests/test_foundation_json_keys_115.py
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```
