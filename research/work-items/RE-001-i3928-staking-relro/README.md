RE-001 i3928 · staking lane: .data.rel.ro input sections at PC32 references of the staking packet builds
=======================================================================================================

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only; the node is
read as data and never run. Partial: this registers data windows. It does not close the staking data,
relocation or unwind gates, and the staking identity gate stays false.

Question
--------

Which complete `.data.rel.ro` input sections (vtables, `&str` records, panic `Location`s) that registered
code reads can be reproduced, slot by slot, from the builds that already reproduce staking code?

Method
------

[relro.py](relro.py) is [RE-001-i3925-vaults-relro/relro.py](../RE-001-i3925-vaults-relro/README.md) with the
builds replaced: it reads the objects that
[RE-001-i3928-staking-rodata-literals/collect.py](../RE-001-i3928-staking-rodata-literals/collect.py) keeps from the
68 build commands of [RE-002-i11364-staking-unwind-115/capture/builds.json](../RE-002-i11364-staking-unwind-115/README.md)
(64 of them leave objects; records.json `builds` lists them). The checks are those of
[RE-009-i3910-storage-relro](../RE-009-i3910-storage-relro/README.md), unchanged:

- the compiled consumer function must equal a registered node window (any component) outside zero-filled relocation fields;
- a PC32 field of that function must name a whole `.data.rel.ro*` input section; the section start is field VA
  + displacement - symbol offset - addend, and the decoded RIP operand must end the instruction;
- every `R_X86_64_64` slot of the compiled section must sit where node `.rela.dyn` has an `R_X86_64_RELATIVE`
  word, the RELATIVE slot set must be the same, and each node addend must hold the compiled slot target: a
  function body equal outside its own relocation fields, or the same string bytes;
- all other bytes must be equal without mask; sections made only of pointer slots are left out, as are sections
  another data-window packet had already registered when the comparison ran.

Each section takes the component of its first matching consumer window and the dependency tag that `origin()`
derives from its slot targets, else the consumer tag. That names one consumer, not exclusive ownership.

Result (see [offline.log](offline.log))
---------------------------------------

The comparison accepts 119 sections, 3,056 bytes, 150 pointer slots, from 113 consumer windows
(`relro.py --verify` rechecks bytes, slots, addends, slot strings and PC32 operands against the node without building).
An earlier run of the same comparison (2026-12-23, its log lost with the scratch folder) gave 125 sections; the
difference is six evm `Expected` vtables that fp-evm-expected-vtables registered in between.

Registered here: **36 sections, 1,056 bytes**. The other 83 sections were registered first, with the same extents,
by RE-003-node115-elf-data-core-dec24-w1 (81) and RE-011-i3912-action-wire-expected-strs (2) before this packet
landed (base origin/main ff11645bf7); they are listed in [withdrawn.json](withdrawn.json) and stay in records.json
as comparison results only.

| Registered rows by component | dependency tag | rows |
| --- | --- | ---: |
| vaults | none | 9 |
| staking | none | 6 |
| staking | rust-std | 3 |
| dex-registry | none | 5 |
| foundation | rust-alloc | 5 |
| foundation | none / vendored-crates | 2 / 1 |
| exchange | none | 3 |
| assets, consensus | none | 1 each |

27 rows (664 B) carry no dependency tag. The staking first-party rows are serde `Expected` str records:
"struct Staking with 6 elements" at 0x641d010, 0x64626a0, 0x6497a68 and "struct EpochState with 2 elements" at
0x641d070, 0x6462700, 0x6497ac8 (16 B each, read by the JSON and two MessagePack visitors). The three rust-std rows
0x644d9f0, 0x6493680, 0x64a7f68 are `Once::call_once_force` closure vtables (dependency credit, not first-party).

Unknowns
--------

- `.got` referents of staking code are 8-byte slots made only of relocation, which this rule does not compare.
- Sections read only by staking functions that are not yet matched cannot be reached by this method.

Files
-----

- relro.py: comparison, registration and `--verify`.
- records.json: all 119 accepted sections with consumer, instruction, slots and owner; relro.bin: their node bytes in order.
- withdrawn.json: the 83 sections registered by other packets.
- offline.log: raw log of the rebuild, the comparison and the post-rebase checks.
- Test: tests/test_staking_relro_115.py.
