# RE-002 #11390 · Two 80-byte ring collectors with inline cleanup

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. All addresses are ELF VAs.

The [owned row study](../RE-002-node115-ring-owned-row-collectors/README.md)
left two cases open where a landing pad drops the ring inline. The
[alloc inventory](../RE-002-node115-alloc-reference-inventory/inventory.tsv)
gives each a single caller and raw hash prefix `5319a6e108`.
The [driver](check.py) verifies both calls. One emitted Rust collector
accounts for two separate target functions.

| Caller site | Function, exclusive end | FDE | LSDA | Raw equal | Placed equal |
|---|---|---|---|---:|---:|
| 0x23b5d9c | 0x23490c0..0x23495d2 | 0x10fa4a8 | 0x2114f0 | 1224/1298 | 1298/1298 |
| 0x23a01bc | 0x235b860..0x235bd72 | 0x10fc0d4 | 0x212658 | 1225/1298 | 1298/1298 |

## What changed in the build

The [existing collector](../RE-002-node115-ring-owned-row-collectors/harness/src/map.rs)
still uses `d.into_iter().collect()` over a VecDeque of owned rows. In a
temporary copy, the driver exports the harness entry and includes
[one additional user](keep.rs) of `VecDeque::<Row>::as_slices`. Keeping
that function reachable changes optimization of the last landing pad.
At offset 1099 the allocation failure path begins dropping the original
ring. Its two slices are dropped separately. Both cleanup paths reload
capacity through r12 after the slice drop calls. The CIE, full CFA
program, personality, nine LSDA entries and exception filter agree for
each target.

The [existing allocator shim](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
is adapted in the temporary build to return a machine word from the
malloc declaration and cast it to a pointer in Rust. This is a
compile-only ABI model. Neither that declaration nor the build options
or exact row type are claimed as original source.

| Single change to the build | Function length |
|---|---:|
| Remove the extra slice user, leaving capacity cached in rbp | 1307 |
| Restore the pointer-returning malloc declaration | 1295 |
| Reduce the row's final field from five words to four | 1284 |

## Placement and limits

All 1218 bytes outside the twenty four-byte RELA fields agree at each
address. The driver checks every symbol role, kind, addend and offset,
then writes destination plus addend minus field VA to just those fields.
Eleven GOTPCREL references use observed slots checked against their
dynamic relocations. Two PLT32 references bind unwind resume. The other
seven PLT32 references bind each instance to its own drop targets.

| Collector | Six slice drops | One vector drop | Vector drop calls |
|---|---|---|---|
| [0x23490c0](23490c0.bin) | 0x24b0c20 | 0x2307130 | 0x2326940 |
| [0x235b860](235b860.bin) | 0x24b2000 | 0x2307b00 | 0x23274d0 |

The driver verifies these helper extents, the 80-byte stride in both
kinds of drop helper and the direct calls in the last column. The Rust
slice and vector drops in this probe have lengths 247 and 437, whereas
the bound target helpers have lengths 292 and 94. They remain outside
the coverage claim. The two placements rely on observed addresses and
do not predict the link layout. Crossing the two sets of drop targets
breaks equality, even with identical collector source and unwind data.

## Replay from repository root

Use Python 3.14, the pinned image and Rust 1.95.0 with the
x86_64-unknown-linux-gnu target. The driver compiles the shim as an
rlib and emits application objects using edition 2024, opt-level 3,
overflow checks, PIE relocation model, four codegen units, ThinLTO,
inline threshold 225 and cold callsite threshold 230. It repeats the
build, compiles all three controls and compares [records.json](records.json),
[offline.log](offline.log) through the command below and both placements.
Neither the node nor the probe runs.

```sh
p=research/work-items/RE-002-i11390-ring-owned-80-inline
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_ring_owned_80_inline_115.py
python3 tools/byte_window_overlaps.py
```

The tests replay recorded objects without Rust. They check source
hashes and registry entries, reject all controls, exchange drop targets,
mutate every byte and binding, and corrupt RELA and unwind metadata.
