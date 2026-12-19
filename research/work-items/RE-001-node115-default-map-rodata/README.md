# RE-001 #3929 · Five switch bases in AgentTracker and Staking readers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 1edee8fdb6. Can the two registered MessagePack reader models
reproduce complete read-only input sections at all five placements?

## Observations

The candidate references at 0x6b3ddc and 0x4f473c lie 900 bytes into
their input sections. At each site the first two LEAs are at code offsets
158 and 236. The last two bases appear in reverse order in the code.

| Reader VA | Code size | Data VA | Data size | LEA offsets in increasing data order |
| --- | ---: | --- | ---: | --- |
| 0x315a860 | 13730 | 0x6b3a58 | 1968 | 158, 236, 639, 2595, 709 |
| 0x4a92560 | 13730 | 0x8949e4 | 1968 | 158, 236, 639, 2595, 709 |
| 0x1989970 | 9999 | 0x4f43b8 | 1956 | 158, 236, 764, 2475, 825 |
| 0x31cf310 | 9999 | 0x6d5800 | 1956 | 158, 236, 764, 2475, 825 |
| 0x4963c70 | 9999 | 0x83ea9c | 1956 | 158, 236, 764, 2475, 825 |

[AgentTracker](../RE-001-node115-agent-map-default/) uses bases at
0, 900, 972, 1872 and 1944. [Staking](../RE-001-node115-staking-epoch-default/)
uses 1928 for the last base. Data VAs equal file offsets.
The [records](records.json) retain unlinked compiler hashes, symbols,
full extents and all LEA encodings. The original packets checked code
and local labels. This packet compares the [linked data](linked.bin)
in VA order against the entire input at each distinct location.

[Replay](defaults.py) uses the [decoder comparator](../RE-001-node115-decoder-switch-rodata/tables.py)
and [reader checks](../RE-001-node115-reader-variant-rodata/variants.py).
All five unlinked compiler hashes match the original registry inputs
directly. Each complete code symbol matches a target FDE extent and
differs only in four-byte relocation operands of kinds 2, 4, 9, 41 or 42.
LEAs supply the VA of each input. Each zero word has a local PC32
relocation. The value is the code VA plus symbol offset and addend
minus the cell VA. Capstone and GNU objdump check local destinations.

All 2,451 words match without masks. Using only the section base
misdirects 1,326 cells. GNU objdump finds 1,288 invalid instruction
targets under that assumption. The other 38 still reach an instruction
inside the consumer, so instruction membership alone is insufficient.
Reusing the first placement of each reader
fails for all 1,470 words at the other three placements. Both four-byte
shifts and one-bit mutations of the first, middle and last byte fail
for every section. After removing placement differences, the first
three subtables of AgentTracker and Staking still differ in 201/225,
17/18 and 225/225 destinations respectively. Shared subtable sizes
alone cannot identify the reader.

The model names and default behavior follow the linked input packets.
These 9,804 bytes establish data identity at observed placements only.
Independent linker layout, original source identities, external helpers,
vtables, unwind and the remaining ELF bytes stay open. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
GNU binutils 2.42, Capstone 5.0.7 and cached locked dependencies.
Run at the repository root. [Build](build.sh) uses the two original
offline build scripts sequentially. A nested scratch name failed the
AgentTracker allocator-api2 relative path override before compilation.
Use fresh single-component names to preserve both harness layouts.
Initial registration used `--discover --register` and `make catalogue`.

```sh
p=research/work-items/RE-001-node115-default-map-rodata
for name in default-map-a default-map-b; do
    bash "$p/build.sh" "$name"
    python3 -B "$p/defaults.py" "work/$name/inputs" >"work/$name.log"
    cmp "$p/offline.log" "work/$name.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[Comparison output](offline.log) includes the negative controls and
the independent disassembly check. No captured program was executed.
