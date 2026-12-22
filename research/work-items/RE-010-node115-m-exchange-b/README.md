# RE-010 #3919 — Can Rust reproduce every exchange source Location and its path?

Component `exchange`, base main `bf0aa906413e5f939677e90712503e713629347f`.
Linux x86-64 #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are unrebased ELF VAs.

## Issue assessment and scope

Valid remaining work in lalalune/hyperliquid-source. CONTRIBUTING identifies the
repository, RE-010-i3919-exchange-remaining-relocations identifies #3919 as
Exchange orchestration, and research/progress.json still has exchange identity
false. This is a local assessment without hosting access. The orchestration map
identified 15 paths and 16 anchors. The exchange data inventory registered no
windows. At this revision none of 17,078 registered data windows touches the
85 proposed objects. The new result is the complete comparison of this
path-selected family, including repeated placements and linked pointees.
No shared registry or gate changes are requested here.

## Offline replay

From repository root with the existing work/index/node-115-fde.tsv, Python
3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ld 2.42 and rustc 1.95.0
(59807616e 2026-04-14), run

```sh
p=research/work-items/RE-010-node115-m-exchange-b
python3 "$p/replay.py" && (cd "$p" && sha256sum -c MANIFEST.sha256)
```

Before integration only, run `python3 "$p/check_registry.py"` for the overlap
check. To regenerate the three comparison artifacts use
`python3 "$p/replay.py" --emit`. Two clean temporary directories under work/
each receive probe.rs and generated Rust expressions from sites.txt. In each,
replay runs

```sh
rustc +1.95.0 --edition=2021 --crate-type=lib -O --emit=obj probe.rs
ld -shared -Bsymbolic -o probe.so probe.o
```

Independent MIT probe using core only. No Cargo dependencies, target execution
or network. Both object and shared library hashes repeat exactly (offline.log).
make doctor passed. make verify validated signed artifacts and imports then
failed on the pre-existing tools/elf_index.py packet digest mismatch. No repair
attempted. Full integration checks remain centralized.

## Observations

The scan selects every .rela.dyn RELATIVE addend starting with
`l1/src/exchange/` in .rodata. All 70 slots sit in .data.rel.ro. Each has one
relocation at +0 and no other relocation starting within its 24 bytes. The
38 distinct compiler input sections contain an eight-byte zero pointer,
u64 length, u32 line and u32 column. Each ABS64 refers to a complete
.rodata.str1.1 name including a trailing NUL outside the length. GNU ld
produced 38 corresponding RELATIVE references. Each linked name occurs
exactly once in target .rodata, independently fixing the required addend.

All 1,680 target record bytes equal unlinked rustc sections without masks.
All 495 path bytes including terminators match. The linked probe stores
its own VA at +0 where the target stores zero. For linked comparison only,
the replay verifies that word against its RELATIVE addend before clearing
it and mapping by full name. It checks the target relocation separately.
There is no claim of raw shared-library equality.

records.json gives the compiler section index, string offset, linked record and
path VAs, raw target bytes, target relocation and LEAs as [FDE start, exclusive
end, instruction VA, bytes]. A direct RIP-relative LEA scan with linear
Capstone decoding from indexed FDE starts found 166 references covering 70/70
records. For example 0x2be7d2d in [0x2bdf8f0,0x2beafa1) addresses 0x644d6d8
for begin_block.rs 1408:40. This establishes instruction references, without
claiming reachability or exhaustive CFGs. Adjacent record substitutions failed
102/102 times. Each of 70 comparisons rejected an addend shifted by one,
wrong kind, changed terminator and changed line. candidates.json contains
separate coordinator rows backed by compiler bytes in probe.bin.

## Inference and limits

Location is inferred from layout, references and Rust reproduction. File names
and coordinates are observed semantic inputs, not predictions of source lines.
Matching by value reuses one compiled site for repeated placements and does
not identify original codegen units or recover the enclosing Rust expressions.
Other paths, indirect references, function identity, vtables and whole-ELF
identity remain open. Next determine which exchange trait-object users can
anchor complete vtables with independently resolved method and drop targets.
