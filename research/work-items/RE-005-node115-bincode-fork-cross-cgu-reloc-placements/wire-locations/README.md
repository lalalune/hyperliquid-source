# RE-005 #3907 · Can both four-word panic sites retain their diagnostic records?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e34e06e9ad9ac4749d3e3cadcfc6e8cda10c2e8e. Static only.

## Evidence and comparison

The adjacent wire-record-link replay agreed with its offline.log. Its
single wire.rs gave length 7 and lines 60 and 56. Here the same MIT Rust
reader uses an inlined refund helper and a local Option before unwrap.
The replay generates two included files under z_forks/bincode-fork/src/de/
in work/. Paths and blank lines are controlled inputs from target ELF
Location records, not an inference of original source text or modules.

| ELF VA of lea rdi | Location VA | RELATIVE addend | File | Line, column |
| --- | --- | --- | --- | --- |
| 0x2cd7f92 | 0x644f218 | 0x437b43 | impls.rs | 499, 20 |
| 0x2cd7f9f | 0x644f3a0 | 0x434850 | decoder.rs | 93, 13 |

Both LEAs and both records (48/48 bytes) agree simultaneously. Both
referenced strings agree including terminators (76/76 bytes). Rustc
emits them consecutively in one mergeable section. LLD placement at
0x434850 gets only the refund addend right. Placement at 0x437b1c
gets only the unwrap addend right. Each image has one exact RELATIVE
of two. No masks or code/data patching. All eight complete target FDE
comparisons retain 2287/2295 equal bytes including all direct calls.
The four indirect displacements listed in wire-record-link still differ.
offline.log records full target and linked bytes, changed offsets,
location and path controls and two independent build hashes per layout.

## Reproduce

From root with work/ present, Python 3.12, Capstone, bundled Rust 1.95.0
LLD and libstd on Linux x86-64. Uses adjacent comparison flags (edition
2021, opt-level 3, overflow checks, v0 symbols, PIC and PIE). Direct
rustc without Cargo. Only rebuilt Rust cuts.rs runs, covering the same
5494 cut/limit combinations across both records.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-locations
    python3 -B "$d/replay_locations.py" >work/locations.log
    cmp "$d/offline.log" work/locations.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

No registration or gate requested. Original CGUs, joint path placement,
panic callees and full ELF identity remain open. Next compare both
indirect panic destinations to the installed Rust core archive.
