# RE-011 · #3917 · Data objects the bridge functions reference

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run. Component `bridge`, gate stays false.

Question: which compiled objects fill the data addresses that registered first-party bridge functions reference and no data window held?
On 2026-12-25 `work/four/data_unc.py` listed 100 of them: 91 in `.rodata`, 3 in `.data.rel.ro`, 6 in `.data`
([destinations.json](destinations.json)), used by 34 functions.

## Method

1. [build.sh](build.sh) rebuilds the harness of each packet that already holds one of the 34 functions, offline, for
   `x86_64-unknown-linux-gnu`, and keeps the objects handed to the linker. [build.log](build.log) is a full run of the 25 harnesses;
   its result equals facts.json.
2. [facts.py](facts.py) takes every compiled function whose bytes equal its #115 function outside the relocation fields, and the data
   sections its relocations name. [facts.json](facts.json) holds those bodies, sections and relocations: compiler output only.
3. [data.py](data.py) places each section: the displacement in the matched #115 instruction, minus the compiled addend, gives its
   address, and all uses in the matched functions must agree. The unit is the whole input section, or one entry of a mergeable section
   (`.rodata.cst*`, `.rodata.str*`). The bytes then have to equal #115 over the whole unit.
4. Jump-table cells are computed as function address + compiled label - table address. A pointer word stays zero, as in the file, and its
   `R_X86_64_RELATIVE` addend is recorded from `.rela.dyn`.

## Result ([offline.log](offline.log))

| | |
| --- | ---: |
| functions rebuilt and equal outside their fields | 34 of 34 (55,234 B) |
| compiled objects placed, all raw-equal | 94 (1,701 B) |
| destinations covered | 100 of 100 |
| jump tables / cells | 5 / 49 |
| pointer slots | 7 |
| rejected single-bit changes / one-byte shifts | 1,701 / 188 |

Registered in [bridge-3917-referenced-data.json](../../data-windows/bridge-3917-referenced-data.json). An extent that another shard
registered first is skipped at registration, and only when both ends agree. That was so for 24 of the 94, so the shard has 70 windows
(1,301 B): 22 come from the RE-003 data-core shard, the jump table 0x46a0bc from the RE-002 layout shard, and the build-mode static
0x64f01c0 from the RE-004 fees data objects. Those are separate builds with the same extents and bytes.

Owners: `bridge`. Library objects carry a dependency: three panic texts of core, one of
alloc, the std `Once` closure vtable 0x63fdb60 and the indexmap Location 0x649e930.

The pointer slots:

| Slot | #115 destination | What the build says about it |
| --- | --- | --- |
| 0x63fdb78, 0x63fdb80 | 0x154d0b0, 0x1543f00 | the std `Once` closure shim and body, 75 B each, equal outside their fields |
| 0x649e930 | 0x449ca9 | the 57-byte path, equal |
| 0x64f0108 | 0x154d390 | initializer of the address cache. The probe has a stand-in there; #115 names the contract registry, which the `arb` harness rebuilds |
| 0x64f01c0 | 0x1568de0 | initializer of the build mode; the probe has a stand-in |
| 0x648c5f8, 0x648c610 | 0x44e0810, 0x46ef6d0 | drop and `Debug` of the 112-byte withdrawal error; the probe type `Failure` is a stand-in |

## Limits

- Placement uses the operands of #115 and slot addends come from its `.rela.dyn`. This is not an independent link.
- For the last four slots of the table only size, alignment, slot position and the zero word are compared. The function a slot names is
  recorded from #115, not rebuilt here.
- Names and texts in the harness sources were chosen to match strings seen in #115. In particular [event_type.rs](event_type.rs)
  replaces the `xxxxxxxxxxxxxx` text that the registered probe of 0x292c850, 0x44dbfd0 and 0x5b09230 has. A same-length text cannot
  be told apart by the code, so its bytes are what the comparison adds.
- `prune` maps the vendored indexmap folder to the path #115 records (`--remap-path-prefix`); line 820, column 30 come from the source.
- The C build of jemalloc is skipped through Cargo's `links` override with the `prefixed` cfg that its build script sets. Without that cfg
  two functions (0x154d390, 0x3b5eaf0) do not match.
- `jsonrec2` uses the cached cc 1.14.0 and libc 0.2.191 where its lock names 1.15.0 and 0.2.192 ([sources.py](sources.py)).
- No code window changes.

## Reproduce

```sh
p=research/work-items/RE-011-i3917-bridge-referenced-data
python3 -B $p/data.py --check
sh $p/build.sh work/bridge-referenced-data && python3 -B $p/facts.py merge work/bridge-referenced-data --check
python3 tools/run_tests.py --only tests/test_bridge_referenced_data_115.py
```
