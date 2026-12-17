# RE-001 node 115: upper-half L1Map destructors for 136-, 152-, 168- and 304-byte rows

Issue 3929 (upper half of node 115 .text). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** One new probe program (`src/bin/l1map_operations_rows.rs`) compiled with Rust 1.95.0 emits 6 functions
that equal 30 complete upper-half .eh_frame FDEs (6,606 bytes) with no registered window at discovery. Every byte
outside the 159 relocation fields and every exception table is equal, and every operand resolves consistently (the
unchanged comparison of the alt-l1map-rows and alt-l1map-ops packets). All 30 are newly registered in
`research/byte-windows/foundation-upper-l1map-row-drops.json`.

| Function | Row size | Windows | Bytes |
| --- | ---: | ---: | ---: |
| `drop_in_place::<L1Map<_, _>>` | 304 | 14 | 2,800 |
| `drop_in_place::<L1Map<_, _>>` | 152 | 3 | 600 |
| `drop_in_place::<L1Map<_, _>>` | 168 | 2 | 400 |
| `drop_in_place::<L1Map<_, _>>` (208-byte body) | 136 | 9 | 1,872 |
| `Vec` `SpecFromIterNested::from_iter` over a BTreeMap `IntoIter` | 136 | 1 | 682 |
| `slice::sort::stable::driftsort_main` (sort_by closure of BTreeMap from_iter) | 168 | 1 | 252 |

All six are Rust sysroot generics (`dependency` rust-core, or rust-alloc for `from_iter`), not first-party credit.

## How the layouts were found

A shape census of the L1Map destructor (`census.py`: prologue, then the element size from the `imul` or
`shl`/`lea` that sizes the ring buffer free) showed free upper-half FDEs for ring element sizes 304 (14), 136 (9), 152 (3)
and 168 (2) that no probe covered. A first try with `(String, [u64; N])` values compiled the ring destructor inline
(516 bytes) and matched nothing. Values that own nested heap data (`Vec<String>` or `L1Map<u64, u64>`, as in the
alt-l1map-ops probes) keep `<VecDeque<_> as Drop>::drop` out of line and give the 200-byte body. The `Vec<String>`
rows are the ones recorded. Both value kinds stay in the probe; for each FDE the search records the first equal
function in symbol order.

The search also equalled 33 lower-half FDEs; they are outside this lane and are listed, not recorded, in
`offline.log`.

## Unknowns

- Types are layout stand-ins: a match fixes the row size and that rows need a destructor, not the key or value types,
  their names or the component that owns each map.
- 47 of the 126 code destinations that `callees.py` inspects reach FDE starts that no registered window covers (listed in
  `offline.log`). Those callees are checked only as FDE starts that the same source symbol reaches consistently within
  one body; their bodies are not compared.

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/rebuild.py --build /tmp/l1map-rows --write --discover
    python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/rebuild.py
    python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/register.py
    python3 -B -m unittest tests.test_upper_l1map_row_drops_115

The first command compiles the probe and repeats the search. Nothing is executed.
