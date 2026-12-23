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
[RE-001-i3925-vaults-rodata-literals/build.sh](../RE-001-i3925-vaults-rodata-literals/build.sh) plus the 27
other vaults-lane harnesses of [build-extra.sh](build-extra.sh) that build offline, and a consumer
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

6,111 sections, 192,880 bytes, 7,195 pointer slots, from 5,512 consumer windows; all 6,111 are raw-equal in
`tools/byte_progress.load_coverage` and no data window overlaps another.

| Dependency tag | Sections |
| --- | ---: |
| vendored-crates | 4,839 |
| rust-std | 275 |
| rust-alloc | 166 |
| rust-core | 282 |
| none (first-party) | 549 |

By consumer component: foundation 5,536, action-wire 305, exchange 68, staking 36, dex-registry 22, assets 29, risk 22, node-runtime 17, fees 16, vaults 12, evm 11, abci 8, bridge 8, orderbook 7, consensus 6, l1-shared 6, constants 2. Most are
upstream tables (serde `Expected` vtables, rmp-serde/serde_json Locations) and are dependency credit, not
first-party credit. The vaults rows: 0x6476b20 vtable [+24 _ZN4core3ops8function6FnOnce40call_once$u7b$$u7b; 0x6476b48 Location std/src/sync/once.rs:219:20; 0x648c498 vtable [+24 _ZN4core3ops8function6FnOnce40call_once$u7b$$u7b; 0x648c4c0 Location std/src/sync/once.rs:219:20; 0x641d200 str record "struct SubAccount with 3 elements"; 0x643bb58 vtable [+24 _ZN46_$LT$T$u20$as$u20$serde_core..de..Expected$; 0x64628b0 str record "struct SubAccount with 3 elements"; 0x64629e0 str record "struct SubAccountTracker with 2 elements"; 0x6488c60 vtable [+24 _ZN46_$LT$T$u20$as$u20$serde_core..de..Expected$; 0x6497c58 str record "struct SubAccount with 3 elements"; 0x6497d88 str record "struct SubAccountTracker with 2 elements"; 0x649ba58 str record "normal".

Owner follow-up (2026-12-23, evm lead, #3918): eight sections read only by EvmContract decoders, which moved
from evm to assets in ownership pass 6 (RE-001-node115-function-owners moved-windows.tsv), follow their consumers:
0x641d170, 0x64202a8, 0x6426210, 0x642ce88, 0x6462810, 0x6472b68, 0x6497bc8, 0x649ba38 (str records
"struct EvmContract with 2 elements" and their Expected vtables; readers 0x1808a60, 0x1f32ee0, 0x2f8d3d0, 0x47e0110
and their visit_seq siblings). records.json component fields and metrics, and the fp-evm / fp-assets shards were
edited by hand; bytes, slots and extents are unchanged.

[census.py](census.py) counts RIP-relative references from the functions that
[the vaults inventory](../RE-001-i3925-vaults-function-inventory/README.md) assigns to vaults. References
into `.data.rel.ro` without a data window: 106 without this packet, 79 with it. `.rodata` (262) and `.data`
(6) are unchanged.

Negative results
----------------

3,701 sections reached by compiled consumers were rejected (offline.log lists each): 1,389 with a slot
whose function target differs from the harness body, 1,959 with a string slot that differs (mostly
Locations whose harness path or line is not the node's), 244 already registered by other packets, 70 made only
of pointer slots, 37 whose slot points into another `.data.rel.ro.local` section, 2 with differing bytes.

Four lane harnesses do not build with `--offline --locked` and are left out: RE-001-i3925-vaults-json-i64-entry,
RE-001-i3925-vaults-json-u64-entry, RE-001-i3925-vaults-subaccount-abi-encode, RE-010-i3925-vaults-address-abi.

Reproduce
---------

```sh
out=$(mktemp -d)
bash research/work-items/RE-001-i3925-vaults-rodata-literals/build.sh "$out"
bash research/work-items/RE-001-i3925-vaults-relro/build-extra.sh "$out"
python3 -B research/work-items/RE-001-i3925-vaults-relro/relro.py "$out"      # dry run; --register rewrites
python3 -B research/work-items/RE-001-i3925-vaults-relro/relro.py --verify       # no build needed
python3 -B -m unittest tests.test_vaults_relro_115
```
