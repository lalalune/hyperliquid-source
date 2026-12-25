# RE-002 #11364 elf-layout-data w5: jump tables of matched functions, from their compiled objects

- Component ID: per window, the owner of the consumer's current `.text` window
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Each registered window is one `.rodata` jump table that rustc 1.95.0 emitted for a
  compiled function whose code equals a registered `.text` window outside relocation fields. Its cells are computed
  from the compiled case offsets and the consumer and table addresses. Every registered byte equals the node.
- Scope included: complete relocatable `.rodata` input sections made only of `R_X86_64_PC32` cells against the
  compiled function, addressed by one `lea` of that function at their first cell. Consumers are registered node115
  `.text` windows with no non-relocation difference whose code has a rip-relative `lea` into `.rodata` that no data
  window covered when the plan ran.
- Scope excluded: other `.rodata` objects of the same consumers (strings, constants, `Location` records), tables
  with a case outside every matched `.text` window, tables
  that meet another shard's window, and any whole-section or whole-ELF claim.

## Why this packet

A census at `494d1cee030` found 688,083 open `.rodata` bytes. About 355 KB of them are runs of int32 cells that
land in `.text` relative to the run start, and about 301 KB of those runs are addressed by a `lea` in a matched
`.text` window. [RE-001-i3914-l1-shared-jump-table-data](../RE-001-i3914-l1-shared-jump-table-data/README.md) and
[RE-007-i3916-risk-jump-tables](../RE-007-i3916-risk-jump-tables/README.md) register such tables one consumer at a
time, for 34 tables. This packet uses their method on the harness builds of every packet with such consumers.

## Result (waves 1 to 5)

| | Tables | Bytes | Builds read |
|---|---:|---:|---:|
| wave 1 | 489 | 20,032 | 25 |
| wave 2 (new tables) | 292 | 16,900 | 179 |
| wave 3 (new tables) | 50 | 56,724 | 251 |
| wave 4 (new tables) | 384 | 27,712 | 729 |
| merge-race fix (dropped) | −41 | −2,884 | |
| wave 5 (new tables) | 21 | 568 | 350 |
| total | 1,195 | 119,052 | |

Wave 1 read the objects of 23 harness crates in plan order and two packet recipes
(`RE-002-node115-l1map-result-drop-glue/match.py --build` and `RE-005-i3912-spot-deploy-readers/build.sh`). Wave 2
adds two parallel crate sweeps and `build.sh OUT [DEPS]` recipes of the planned packets (`work/w5_recipes.sh` in the
worker checkout: run the recipe, then `extract.py --objects`). It also plans the copies of
RE-001-node115-exact-copy-registration under the packet of their origin window. In the wave 2 import, 51 found
tables meet a data window of another shard. 62 have a case before the consumer's start. Both groups are left out.

Wave 3 accepts a case before the consumer's start when it lands in another matched `.text` window. These are
large rmp_serde reader tables. The compiled section holds code before the consumer's symbol, and the node places
that code as the window just before the consumer. The cells still come from the object and must equal the node.
In wave 3, 69 found tables meet another shard's window. 6 have a case outside every matched window. Both groups are
left out.

Wave 4 adds the builds of `work/w5_recipes.sh` (each packet's own `build.sh` recipe) and the two remaining
harness sweeps, 729 builds in all. 222 found tables meet another shard's window, 88 meet another table of this
packet and 10 have a case outside every matched window. All three groups are left out.

Wave 4 and PR #19847 (`b07754268d`, #11363 data objects from packet recipes) merged in the same window and
registered 41 of the same tables. `register.py --drop-taken` removed them from this packet; every other committed
record keeps its order.

Wave 5 (2026-12-25) covers 703 consumers whose `.text` window a relocation-replacement packet registered.
Such a packet has `placed.bin` and no crate or recipe of its own, so `packet_crates()` finds nothing.
[chains.py](chains.py) follows the window's `prior_candidate` chain to the first packet that has crates. It builds those
crates (386 builds, 350 kept) with the unchanged `Matcher` and `compare.build`. The builds found
tables for 106 consumers. Most of those tables were registered in the meantime by other shards (23 found tables meet
one and 2 have a case outside every matched window), so wave 5 adds 21 tables.

## Method

[extract.py](extract.py) `--plan` lists consumers and orders packets by the bytes of table-like cells at their
`lea` targets. That estimate only orders the work; the objects decide what a table is. `--run` builds each crate of
a consumer packet with the unwind comparison's build (`compare.build`: release, `--offline --locked`,
`-C save-temps`, rustc 1.95.0, its own target folder), and `--objects DIR RECIPE` reads the objects of a packet's
own build recipe. A recipe can also name a harness kept in another packet's folder, and those crates are planned
too. A compiled function serves a consumer if:

- its size is the window's size;
- its code equals the node's code outside relocation fields and allowed linker relaxations;
- at least `compare.WEAK` bytes lie outside those fields.

Its tables are read as in `jt.py`. A cell's case offset is its symbol value plus addend, minus the cell offset and
the function offset.

[register.py](register.py) checks every record again against the node:

- the consumer is still a matched `.text` window of the compiled size;
- every case target lies inside a matched `.text` window (the consumer's, or the window just before it);
- the node consumer has a rip-relative `lea` at the recorded offset, and that `lea` names the table;
- every inner `lea` names the table plus its cell byte;
- the cells `S + case - T` equal the node;
- no data window of another shard, and no other table of this packet, meets the table.

The node's cells are never copied: [placed.bin](placed.bin) is written from the case offsets in
[records.tsv](records.tsv). Imports are append-only. Committed rows keep their order and source offsets, and new
rows follow them. Window ids are `node115-elf-layout-w5-jt-<table address>`.

The table extent is the compiled section's size. If a record dropped its last case together with the count, the
remaining prefix would still equal the node. So the boundary rests on the object, as in `jt.py`.

## Reproduce

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w5-jump-tables
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/register.py --check       # committed tables against the node, shard and pins
python3 $p/register.py --self-test   # corruption controls
python3 -m unittest tests.test_elf_layout_data_w5_jump_tables
# rebuild the input (hours): python3 $p/extract.py --run, or --objects DIR RECIPE after a packet recipe
W5_EXTRACT=work/jt-data/extract python3 $p/register.py
```

[offline.log](offline.log) holds two imports from the same snapshot with equal hashes, the checks and the test.
`tools/byte_window_overlaps.py` reports two `.text` byte-window overlaps of other shards at this base
(`assets-3908-dec24.json` against `re-010-node115-exchange-decimal-votes.json` and `re-004-node115-fees-spot-value.json`).
This packet adds no `.text` window, and it reports none for this packet.
