# RE-001 #3906 · Parallel L1Map collection at 0x3c6e0e0

Foundation, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7abdf5971d. The [parallel dedup packet](../RE-001-i3912-l1map-par-dedup/)
identified this sibling but left its collector open. Does the same
algorithm explain the complete function with owned nested values?

## Observations

All ranges are ELF VAs with exclusive ends. The caller at
0x3bf6950..0x3bf9359 copies 16 bytes from +888, appends a word,
and passes the 24-byte input at rsp+64 and output at rsp+608
to 0x3c6e0e0 at 0x3bf7ab5. The callee initializes (0,8,0) and
calls 0x3d9d790. At 0x3c6e146 a count below two skips the sort.
Counts 2 through 20 take 0x436ef10. Higher counts take the call
through 0x64e9028 to 0x36e50d0. All paths converge at the call
to 0x3d9ba40. That routine compares 16+4 bytes of neighboring
56-byte rows, swaps on equality, and has both a release scaled by
16 and a consuming tree step at 0x3908620.

The post-call length at 0x3c6e169 determines the representation.
Up to and including 64, the code initializes head zero, calls
0x45637d0 with zero in ESI and copies 32 bytes to the result.
Above 64 it multiplies by 56, calls 0x387cc00 with result+8,
then writes 0x8000000000000000 at result+0.

## Inference and controls

[lib.rs](lib.rs) adapts the MIT probe with an unindexed Rayon
filter-map, 20-byte keys and a nested L1Map of two u64 words per
inner row. This is a layout hypothesis. The producer models the
iterator shape. The comparison does not establish its transformation,
the original key type or the inner map's exact types. The proposed
stable sort and dedup retain the last row per key. The callee
mismatches below limit that inference.

| Complete range | Raw equal | Equal outside fields | FDE |
|---|---:|---:|---|
| 0x3c6e0e0..0x3c6e25b | 334/379 | 327/327 | 0x12475a4 |
| 0x436ef10..0x436f04a | 310/314 | 310/310 | supporting only |

Two builds agree. A separate inline pack function takes ownership of
the vector after dedup. Moving its logic directly into the collector
emits 373 bytes. The control changes the loads at +0x7a and has
one fewer panic-in-cleanup reference. The control preserves the two
thresholds. No instructions or padding were inserted.

[census.py](census.py) checks full FDEs against STT_FUNC sections
and uses the earlier map packet's operand and unwind checks. Only
13 four-byte PLT32/GOTPCREL fields with addend -4 are excluded in the
collector. Each must resolve to its recorded destination. Insertion
sort has one memcmp field. Replay checks GOT addends, import names,
the resume stub, CIE, CFI and the 60-byte LSDA at 0x2f9e9c, allowing
placed pointers and trailing CFI alignment nops. Short, long, shifted
and every one-byte bit flip are rejected, including a redirect from
the sort slot to its contents. [census.json](census.json) retains
caller bytes, target code, symbols, helper results, unwind bytes and
the control. [bodies.bin](bodies.bin) is the unlinked collector.

Only this first-party collector is registered. Eight other local
helpers differ in extent, including the parallel extend (680 vs 765),
dedup (598 vs 802), tree collect (2455 vs 450) and shrink (336 vs 327).
The sort and three cleanup misses are recorded separately. No helper
credit. The actual producer, complete helper bodies, data, vtables,
runtime imports, final placement and whole ELF remain open. No gate
change. Next test whether the inner map cleanup can reproduce the
inlined tree step in 0x3d9ba40.

## Reproduce

From the repository root on Linux x86-64 with fresh build names,
[build.sh](build.sh) builds only Rayon from the existing locked
offline probe graph. Rust 1.95.0 compiles the library with eight
codegen units and checked overflow and a ThinLTO driver with the
existing jemalloc shim. The linker is true. Neither probe nor node
runs. Versions, hashes and raw output are in [offline.log](offline.log).

```sh
p=research/work-items/RE-001-parallel-nested-3c6e0e0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" nested-a
bash "$p/build.sh" nested-b
python3 -B "$p/census.py" work/nested-a work/nested-b
for pair in '3bf6950 3bf9359' '3c6e0e0 3c6e25b' '3d9ba40 3d9bd62' '436ef10 436f04a'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use `--write` on the census command to regenerate the saved comparison.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.
