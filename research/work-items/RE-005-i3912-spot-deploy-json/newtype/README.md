# RE-005 #3912 · Identify the compact registerToken helper among 11 lookalikes

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs for `artifacts/node/115/hl-node`. This extends the
[parent comparison](../README.md) using the same Rust source at
`55710c1d70090f32f07ae1040f0c28e1297a34e4` and the same patch.

## Observations

The compact writer's call at 0x538560d reaches the complete FDE
[0x5127400, 0x5127636). Its Rust object relocation at +110 names the
TaggedSerializer helper. That exact symbol has the SHA-256 recorded
by the parent. See [raw output](offline.log) for the 12 relocations and
the 40 raw differences. Of 566 bytes, 526 are raw-equal and all 518
outside the four-byte fields agree. The fields have addend -4 and are
nine PLT32, two PC32 and one GOTPCREL. Flipping the first opcode or
omitting the first mask fails the comparison.

All 11 full-length matches in [0x5122670, 0x6400000) have the same
destinations except at offset 268. At 0x512750b the call reaches
0x5a29b10, whose key references spell name, szDecimals and weiDecimals.
The object names TokenSpec at that site. The other ten copies all fail
this destination check, including 0x5122670 and 0x512f150 which both
call 0x53a6400. No copies are counted.

The panic text at 0x91c251 agrees. The target's relative relocations
at 0x64a1ea0 and 0x64df730 resolve to the source path at 0x449ad3
(serde_json/src/ser.rs, line 641 column 42 in the Location) and
0x1680e60 respectively. The source names core::panicking::panic.
The RawValue unreachable branch in vendored serde_json 1.0.154
agrees with the location. Full path and panic body identity remain open.

There were multiple 566-byte FDEs in one object. Selecting by length
alone failed because one saved rbp and the other did not. The
.rela.eh_frame PC32 relocation to this function identifies the right
record. All 14 decoded rows agree, with no LSDA on either side.

## Reproduce

Run from the repository root with Python 3.12, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0 and the parent's offline locked ThinLTO build options.
The script only compiles and reads ELF files. No executable under test runs.

```sh
P=research/work-items/RE-005-i3912-spot-deploy-json/newtype
python3 "$P/compare.py" work/compact-helper-a --build
python3 "$P/compare.py" work/compact-helper-b --build
python3 "$P/compare.py" work/compact-helper-a | diff -u "$P/offline.log" -
python3 "$P/compare.py" work/compact-helper-b | diff -u "$P/offline.log" -
```

## Inference and limits

The parent edge and the unique payload call identify the compact
registerToken specialization. The escaped-string writer (0x50a3510,
552 bytes) and all six reserve calls (0x5963a10, 142 bytes) agree
outside their own relocations. The comparison does not close their
descendants. serialize_entry at 0x509a2b0 is 522 compiled versus
524 target bytes. The target clears eax at 0x509a3a6 before restoring
rsp. The object goes straight to the stack adjustment at +0xf6.
TokenSpec is 320 versus 326. At 0x5a29b34 and 0x5a29be1 the target
increments a register and stores the new length. The object increments
memory directly at +0x24 and +0xce. These observations do not normalize
instructions or give partial credit to unequal bodies. The earlier direct
serializer search withheld this helper in its rule_h_withheld list.
This comparison disambiguates the caller but leaves those mismatches
open. No window registration, first-party credit or gate change.
Next isolate the pointer argument of the name field at 0x506bee0
and the two byte fields at 0x50768e0 before comparing TokenSpec again.
