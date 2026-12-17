# RE-001 node 115: upper-half L1Map destructors for 136-, 152-, 168- and 304-byte rows

Issue 3929 (upper half of node 115 .text). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** New probe programs (`src/bin/l1map_operations_rows.rs` and the generated `l1map_operations_sweepNN.rs`) compiled
with Rust 1.95.0 emit 30 functions
that equal 59 complete upper-half .eh_frame FDEs (26,559 bytes) with no registered window at discovery. Every byte
outside the 513 relocation fields and every exception table is equal, and every operand resolves consistently (the
unchanged comparison of the alt-l1map-rows and alt-l1map-ops packets). All 59 are newly registered in
`research/byte-windows/foundation-upper-l1map-row-drops.json`.

| Function | Row size | Windows | Bytes |
| --- | ---: | ---: | ---: |
| `drop_in_place::<L1Map<_, _>>` | 304 | 14 | 2,800 |
| `drop_in_place::<L1Map<_, _>>` | 152 | 3 | 600 |
| `drop_in_place::<L1Map<_, _>>` | 168 | 2 | 400 |
| `drop_in_place::<L1Map<_, _>>` (208-byte body) | 136 | 9 | 1,872 |
| `Vec` `SpecFromIterNested::from_iter` over a VecDeque `IntoIter` | 120, 136, 168, 200, 208, 224 (2), 248, 272, 304 | 10 | 6,459 |
| `Vec` `SpecFromIterNested::from_iter` over a BTreeMap `IntoIter` | 72, 80 (2), 96, 104, 136, 144, 168 | 8 | 5,545 |
| `<BTreeMap<_, _> as Drop>::drop` | 96 (2), 104 (2), 176, 200, 208 (2) | 8 | 1,635 |
| `VacantEntry::insert_entry` | 136, 200, 208 | 3 | 1,372 |
| leaf edge `Handle::insert_recursing` (split closure of `insert_entry`) | 136 | 1 | 5,624 |
| `slice::sort::stable::driftsort_main` (sort_by closure of BTreeMap from_iter) | 168 | 1 | 252 |

All are Rust sysroot generics (`dependency` rust-core for the destructors and the sort, rust-alloc otherwise), not
first-party credit.

**Correction.** The 10 VecDeque `from_iter` windows were first registered (commit eec97c98e5) with labels that said
"over a BTreeMap IntoIter"; the recorded probe functions collect a `VecDeque` `IntoIter` (ring rows). `register.py` now
derives the iterator from the recorded symbol and the labels are corrected.

## How the layouts were found

A shape census of the L1Map destructor (`census.py`: prologue, then the element size from the `imul` or
`shl`/`lea` that sizes the ring buffer free) showed free upper-half FDEs for ring element sizes 304 (14), 136 (9), 152 (3)
and 168 (2) that no probe covered. A first try with `(String, [u64; N])` values compiled the ring destructor inline
(516 bytes) and matched nothing. Values that own nested heap data (`Vec<String>` or `L1Map<u64, u64>`, as in the
alt-l1map-ops probes) keep `<VecDeque<_> as Drop>::drop` out of line and give the 200-byte body. The `Vec<String>`
rows are the ones recorded for the drops. Both value kinds stay in the probe; for each FDE the search records the first equal
function in symbol order.

The search also equalled 21 lower-half FDEs; they are outside this lane and are listed, not recorded, in
`offline.log`.

## Layout sweep

A skeleton search (instruction mnemonics only) of free upper-half FDEs against the compiled L1Map probe functions
found Vec `from_iter` bodies with other row sizes. `gen_sweep.py` writes 13 programs with rows
`(Three, (V, [u64; k]))` for k = 0..40 and V = `Vec<String>` (row 8(k+4) bytes) or `L1Map<u64, u64>` (32 bytes, row
8(k+5) bytes). Its search added 9 `from_iter` windows; two more equal FDEs (`0x5b779f0`, `0x5b79ef0`) were registered
by an orderbook packet while this ran and are not recorded here (already registered). Row sizes in the labels are
derived from the stand-in symbol (`register.py`, `row_size`).

The sweep was then extended to `Bytes<16>`, `Bytes<20>`, `Bytes<32>` and `u64` keys (k = 0..24), because the key type
changes which generic functions rustc keeps out of line; that added 6 BTreeMap `from_iter`, 3 `insert_entry` and one
`insert_recursing` window. Row sizes come from the stand-in symbol (`register.py`, `row_size`).

A last extension adds values of two or three `L1Map<u64, u64>` plus `[u64; k]` (k = 0..20) for the same four keys,
because the near-miss BTreeMap code of the alt-l1map-ops probes came from multi-map values; it added 8 `BTreeMap`
`Drop::drop` and 2 BTreeMap `from_iter` windows.

## Unknowns

- Types are layout stand-ins: a match fixes the row size and that rows need a destructor, not the key or value types,
  their names or the component that owns each map.
- 86 of the 390 code destinations that `callees.py` inspects reach FDE starts that no registered window covers (listed in
  `offline.log`). Those callees are checked only as FDE starts that the same source symbol reaches consistently within
  one body; their bodies are not compared.

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/rebuild.py --build /tmp/l1map-rows --write --discover
    python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/rebuild.py
    python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/register.py
    python3 -B -m unittest tests.test_upper_l1map_row_drops_115

The first command compiles the probe and repeats the search. Nothing is executed.
