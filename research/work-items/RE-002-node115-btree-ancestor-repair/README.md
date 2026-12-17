# RE-002 · BTree removal and shared ancestor repair

For #3906, can shared callers and alternate layouts reproduce more of the
[83 remaining leaf witnesses](../RE-002-node115-btree-strides/linked-comparison.json)?
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [registry snapshot](previous.txt) lists the 130 intersecting entries
at `cf6563dbc`, unchanged at `a31ecfed9`. Each line gives the address, ID,
source SHA-256 and target SHA-256. All credit is for Rust dependencies.

## Observations

The [comparison](comparison.json) reproduces 40 more leaf functions outside
relocations, including 24 complete placements. It lists 43 unmatched addresses.
The other 12 functions comprise eight balancing helpers, three ancestor
repairs and a search. The earlier unlinked candidate at `0x1c62220` remains
in the registry history of its entry. The other 129 prior entries serve
as independent helpers without additional credit.

| Placement | Functions | Bytes | Raw equal | Unresolved calls |
| --- | ---: | ---: | ---: | ---: |
| New and exact | 35 | 43,337 | 43,337 | 0 |
| New and partial | 16 | 28,175 | 28,107 | 17 |
| Prior and now exact | 1 | 1,496 | 1,496 | 0 |

The archives span 73,008 bytes. Equality before placement is 69,164 bytes
and after placement is 72,940. The registry gains 71,510 equal positions
after crediting the previous 1,430 equal positions at `0x1c62220`.

At `0x1d46d95` the length load uses displacement `0x62`. The first element
copy uses `8 + 8*i`. The arithmetic at `0x1d46dce..0x1d46de3` computes
`i + 4*(4*i + i)`. Overlapping loads at offsets `0x64` and `0x71` cover
21 bytes. The next element starts at `0x79`. The second array thus follows
the length. Inferring both sizes just from the length displacement omitted
this layout. The 8-byte key and 21-byte value reproduce both 1,900-byte
functions at `0x1d46d70` and `0x4d2ad00`. Source types remain unknown.

## Method and limits

The independent [Rust probe](probe.rs) takes 107 remove_entry addresses.
For 49 pairs it also instantiates pop_first, pop_last, retain and extract_if.
This exposes a separate fix_node_and_affected_ancestors helper in 46
compiler sections. The synthetic Drop models a potentially unwinding call.
Its code receives no credit. These instantiations test layout, calling
convention and sharing, without identifying the original application types.

The [replay](rebuild.py) uses rustc 1.95.0, PIC, opt-level 3, ThinLTO and
16 codegen units with the parent packet's locked allocator and sysroot.
It checks all 565 named definitions in six method families against equal
length .text FDEs within 2 MiB of the three inherited BTree anchors.
Only four-byte compiler RELA fields are initially zeroed. Whole sections
and all matching aliases undergo the inherited FDE, CIE, unwind program
and applicable exception table checks. The report retains the unwind
records for the measured functions, including 24 with LSDA bytes.

* 63 shared bindings come from previously placed functions outside the
  measurements. The replay checks each referenced operand, source path and
  Location or literal. The clone study supplies the memcmp import and two
  panic slots, rechecked against dynamic symbols and relative relocations.
* For each cluster the replay enumerates four identical map.rs Locations,
  seven node.rs Locations and seven copies of the height assertion. Only
  one copy of each is within 144 bytes of the lowest earlier binding of
  its kind. Offsets are −144, +24 and +61 respectively. This is a local
  placement rule. All alternatives remain in the report.
* Direct calls use all matching compiler aliases of already placed
  helpers within that cluster. The search places balancing before repair,
  then repair before removal. Two calls at `0x1d4b1e0` each have two
  compatible steal helpers. Both fields remain masked.
* The cleanup search excludes all 181 surveyed functions and the earlier
  leaf witnesses. It tests .text FDEs of 301–15,999 bytes in the same
  radius. It takes the most frequent word-load displacement in each
  compiler leaf and cross-checks the earlier layout. The independent
  caller at `0x3517560` in the preceding study supplies the pattern of
  eight such loads and seven direct calls to one function. Six-call
  cases are retained but excluded. Nine leaves have a unique prediction,
  nine have multiple candidates and six have none. A unique prediction
  is a local binding hypothesis tested against the complete caller. It
  does not establish the identity or behavior of the cleanup routine.
* For each of 11 ambiguous fields, one trial agrees when other unresolved
  calls remain masked. The 24 trials do not affect the placed archive.
  All 17 open PLT32 fields retain compiler zeros. Changing each of the
  other 947 operands by eight, flipping the first opcode or shifting the
  boundary by one byte breaks the corresponding comparison.

## Offline replay

Use a fresh output directory. The [log](replay.txt) records the rebuild
and archive checks. The inherited comparison permits consistent compiler
symbol renaming and CIE back-pointer differences after resolving the CIE.
This run also reproduced the report byte for byte. No node, visor or
probe was executed. Code callers, shared data, the full link and
whole-ELF identity remain open.

```sh
p=research/work-items/RE-002-node115-btree-ancestor-repair
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/leaf-extra/track/replay
PYTHONPATH=.:tools python3 -B -m pytest -q --tb=short tests/test_first_party_byte_census_115.py -k ancestor_repair
```
