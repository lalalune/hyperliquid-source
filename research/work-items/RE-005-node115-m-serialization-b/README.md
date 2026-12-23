# RE-005 #3907 · Integer decoder GOT pairs in node #115

Can a linked Rust build reproduce the six loader records behind the three
integer decoder pairs, including their folded error destination?

Linux x86-64, ELF VAs, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inspected main bf0aa906413e5f939677e90712503e713629347f and replayed at
fb70a31a1abb64d7b659372828a5ff54f225d06f.

The [lalalune #3907 attribution](../RE-005-i3907-tcp-greeting-writer/)
and [data inventory](../RE-005-node115-serialization-data-references/)
support a valid remaining serialization question. Live issue status was
not queried. The [cross-CGU packet](../RE-005-node115-bincode-fork-cross-cgu-reloc-placements/)
already identified these slots, the decoder roles and helper sharing.
The new comparison builds a PIE with a complete six-word GOT, checks all
six linked Elf64_Rela objects against previously uncovered file ranges and
tests the transitive destinations. No new function or vtable is claimed.

## Offline replay from root

```sh
p=research/work-items/RE-005-node115-m-serialization-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0
(59807616e), bundled LLD 22.1.2. The replay runs bash "$p/build.sh"
for the exact compiler and linker commands and writes scratch under
work/msb. Append --write to the Python command to regenerate evidence.
Only static file reads of the node and linked probe. make doctor completed.
make verify authenticated signatures and imports then stopped on the existing
tools/elf_index.py packet digest mismatch. No changes to that file.

## Observations

| Type | Caller | GOT pair | RELA pair | Slow body | Table |
|---|---|---|---|---|---|
| u64 | 0x2cd7ac0 | 0x64e6c38 | 0x14aaf8 | 0x58225c0 | 0x935c24 |
| u32 | 0x2cd79c0 | 0x64e7f70 | 0x14e488 | 0x5822490 | 0x935c14 |
| usize | 0x2cd7bb0 | 0x64e7f80 | 0x14e4b8 | 0x5822710 | 0x935c34 |

probe.rs takes both function addresses per type in separate objects using
the project's MIT cross-CGU harness. LLD identical code folding leaves
three distinct helper slots pointing to one body. The actual call operands
in each caller FDE select the target slots independently of the dynamic
addends. The registered function roles supply the destination VAs. For
each linked RELA the replay places r_offset at the corresponding slot,
preserves r_info and maps r_addend by compiler symbol. The observed
relocation index determines where to compare. All 144 placed bytes agree
without masking. The reverse scan finds no other RELA pointing at these
four starts. offline.log preserves both sets of coordinates and raw records.

The split build uses each type's helper slot internally. The target slow
bodies all use 0x64e7f78. This is consistent with within-unit alias merging.
Placement explicitly binds those calls to that slot and each LEA to the
listed table. Raw unequal byte counts are 10, 13 and 10 respectively.
All 939 function bytes including the shared 14-byte helper at 0x5822700
then agree, as do 12 signed table cells recomputed from linked block offsets.
These are checks of prior work. Twenty negative checks include shifted
RELA pairs, exchanged addends, adjacent equal-sized decoder bodies,
neighboring tables, bit changes and a different slot for the same helper.

## Limits

candidates.json contains only the three 48-byte .rela.dyn pairs accepted
by byte_progress.compare_data. placed.bin contains their placed source
records in row order. The zero GOT words and their bindings are retained
in records.json. Every GOT byte is a relocation field, so the comparator
excludes those windows. No independent prediction of global addresses,
original linker options, other GOT users, remaining module data, runtime
behavior or full identity. No shared registry or gate changes.
