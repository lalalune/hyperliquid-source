# RE-006 #3915 · Orderbook Tif name arrays on #115

Can a linked Rust array built from the project's Tif codec account for all
three visitor name tables, including the destinations of the dynamic pointers?

Base main bf0aa906413e5f939677e90712503e713629347f. Linux x86-64
artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static offline comparison. Project source and this packet use MIT.

## Issue assessment and scope

Valid remaining data work on main. The local #3915 orderbook
[data inventory](../RE-006-i3915-orderbook-data-inventory/coverage.tsv)
marks all three pointer tables open. The [codec packet](../RE-006-tif-codec-115/README.md)
already identified names, pools and visitor behavior. The expected-vtables
packet compared different objects. Checking the base data registry and its
shards by interval found only the six long literals covered in these ranges.
The new comparison covers the linked arrays, their relocation relationships
and the nine short slices. Issue association comes from local RE-006 #3915
evidence. No hosting metadata or live issue status was available.

## Observations

| Table VA | First slice VA | Visitor FDEs checked | Raw equal |
|---|---|---:|---:|
| 0x6432898 | 0x5f145e | 4 | 80/80 |
| 0x648a608 | 0x7d0c45 | 4 | 80/80 |
| 0x64a2b28 | 0x91e4f1 | 2 | 80/80 |

Each indexed extent decodes to its end and contains a RIP-relative LEA of
the table followed within two instructions by a count of five. In records.json
each xref gives hex FDE start..end, LEA VA and bytes, count VA and bytes.
The rebuilt dynamic symbol is an 80-byte object. Five 16-byte Rust string
slices explain the count and extent. The file words at offsets 0,16,32,48,64
are zero in both images. Each has exactly one symbol-free R_X86_64_RELATIVE
in .rela.dyn. Lengths are 3,3,3,14,17. No masks. All 120 pointed-to bytes
agree across the three copies. Given each recorded first slice placement,
all other addends follow from the linked source offsets 3,6,9,23. Absolute
placement is observed, not predicted. The fourth occurrence of the 40-byte
sequence at 0x642190 is outside these three graphs.

The 24 negative checks reject starts shifted by -16, +16 and +80, exchanged
equal-length pointers, a pointer to the identical fourth occurrence, missing
and mistyped relocations and a length change for each copy. The interpretation
as Tif error-name lists uses the earlier visitor evidence. No vtable, code,
allocator, dispatch, matching behavior or whole-module gate is claimed.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e, LLVM 22.1.2), GNU binutils 2.42. Requires the existing
work/index/node-115-fde.tsv. No Cargo or network access.

```sh
p=research/work-items/RE-006-node115-m-orderbook-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
```

Replay builds in a fresh temporary directory d under work using these commands
with d and p expanded by Python. Neither ELF is executed.

```sh
rustc +1.95.0 --edition=2021 -O --crate-type=rlib --crate-name=codec src/node115-tif-name-codec/src/lib.rs -o "$d/libcodec.rlib"
rustc +1.95.0 --edition=2021 -O --crate-type=cdylib --extern "codec=$d/libcodec.rlib" "$p/table.rs" -o "$d/table.so"
```

Initial generation used `python3 "$p/replay.py" --write`. Default replay
checks exact records and candidate rows and calls tools/byte_progress.py
compare_data. compiled.bin contains only linked source bytes, table then
five slices. candidates.json proposes 240 table bytes and 27 short literal
bytes for coordinator review. No registry edits. records.json preserves raw
bytes, relocation data, selected xrefs and control outcomes. make doctor ran.
make verify authenticated the inputs then failed at the pre-existing
tools/elf_index.py packet digest mismatch.
