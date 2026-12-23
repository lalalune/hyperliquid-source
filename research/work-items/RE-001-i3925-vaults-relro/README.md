RE-001 i3925 · vaults lane: .data.rel.ro input sections at PC32 references of vaults harness builds
====================================================================================================

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only; the node is
read as data and never run. Partial: this registers data windows. It does not close the vaults data,
relocation or unwind gates, and the vaults identity gate stays false.

Question
--------

Which complete `.data.rel.ro` input sections (vtables, `&str` records, panic `Location`s) that registered
code reads can be reproduced, slot by slot, from the six vaults harness builds that already reproduce that code?

Method
------

[relro.py](relro.py) loads the checks of [RE-009-i3910-storage-relro](../RE-009-i3910-storage-relro/README.md)
unchanged (`Build`, `check_slot`, `origin`, `describe`, `zero_fields`) and runs its `compare()` with two
changes: the builds are the six harnesses of
[RE-001-i3925-vaults-rodata-literals/build.sh](../RE-001-i3925-vaults-rodata-literals/build.sh), and a consumer
may be a registered window of any component (storage accepted only storage consumers). The rules are:

- the compiled consumer function must equal its registered node window outside zero-filled relocation fields;
- a PC32 field of that function must name a whole `.data.rel.ro*` input section; the section start is field VA
  + displacement - symbol offset - addend, and the decoded RIP operand must end the instruction;
- every `R_X86_64_64` slot of the compiled section must sit where node `.rela.dyn` has an `R_X86_64_RELATIVE`
  word, the RELATIVE slot set must be the same, and each node addend must hold the compiled slot target: a
  function body equal outside its own relocation fields, or the same string bytes;
- all other bytes must be equal without mask; sections made only of pointer slots are left out (the catalogue
  has no non-relocation byte to compare), as are sections another data-window packet already registered.

Each section takes the component of its first matching consumer window and the dependency tag that `origin()`
derives from its slot targets (std/core/alloc paths, `z_vendor` paths), else the consumer's tag. That names one
consumer, not exclusive ownership. Labels of first-party vtables carry the harness symbol of the slot target.

Result (see [offline.log](offline.log))
---------------------------------------

2,664 sections, 87,656 bytes, 3,333 pointer slots, from 2,295 consumer windows; all 2,664 are raw-equal in
`tools/byte_progress.load_coverage` and no data window overlaps another.

| Dependency tag | Sections |
| --- | ---: |
| vendored-crates | 2,102 |
| rust-std | 171 |
| rust-alloc | 120 |
| rust-core | 118 |
| none (first-party) | 153 |

By consumer component: foundation 2,474, action-wire 90, exchange 27, dex-registry 15, evm 13, staking 11, node-runtime 8, assets 6, l1-shared 6, bridge 5, risk 3, vaults 3, constants 1, fees 1, orderbook 1. Most are
upstream tables (serde `Expected` vtables, rmp-serde/serde_json Locations) and are dependency credit, not
first-party credit. The three vaults rows are two `dyn Expected` vtables of vault visitors (0x643bb58,
0x6488c60) and one str record (0x649ba58).

[census.py](census.py) counts RIP-relative references from the functions that
[the vaults inventory](../RE-001-i3925-vaults-function-inventory/README.md) assigns to vaults. References
into `.data.rel.ro` without a data window: 106 without this packet, 92 with it. `.rodata` (262) and `.data`
(6) are unchanged.

Negative results
----------------

2,423 sections reached by compiled consumers were rejected (offline.log lists each): 1,814 with a slot
whose function target differs from the harness body, 416 with a string slot that differs (mostly
Locations whose harness path or line is not the node's), 126 already registered by other packets, 58 made only
of pointer slots, 7 whose slot points into another `.data.rel.ro.local` section, 2 with differing bytes.

Reproduce
---------

```sh
out=$(mktemp -d)
bash research/work-items/RE-001-i3925-vaults-rodata-literals/build.sh "$out"
python3 -B research/work-items/RE-001-i3925-vaults-relro/relro.py "$out"      # dry run; --register rewrites
python3 -B research/work-items/RE-001-i3925-vaults-relro/relro.py --verify       # no build needed
python3 -B -m unittest tests.test_vaults_relro_115
```
