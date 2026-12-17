# RE-005 #3917 finished withdrawal ring conversion

Bridge, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on revision 892eb6ee3762f4fdd94ff00530f2a53653cb98d2.

## Reproduce

From project root with Python 3, GNU readelf, rustc 1.95.0 and the
locked offline allocator dependencies in finished-bulk-placement, run

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/finished-ring-collector
bash "$q/../finished-bulk-placement/build.sh" work/alloc-a work/alloc-b
bash "$q/build.sh" work/alloc-a work/col-a
bash "$q/build.sh" work/alloc-b work/col-b
python3 -B "$q/replay.py" work/col-a work/col-b
rustc +1.95.0 --edition=2021 -O --test "$q/rings.rs" -o work/rings3917
work/rings3917 --nocapture
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Here alloc-a/b were work/i3917bulk and work/i3917bulk2 from the prior
packet, col-a/b were work/col3917a and work/col3917b. Only reconstructed
tests run. Source digest covers the sorted JSON input hash map, including
the allocator workspace and build script. Comparison adapts the adjacent
finished-bulk-placement ELF reader. No masks.

## Evidence

- Change types: non-ui
- Proof of change: previously unregistered dependency bodies. Controller
  candidates follow bodies.json order, placed_hex offset 0 for each.
  ELF VA 0x388e480 rust-alloc FromIterator 391/425 raw, 425/425 placed.
  0x3dcc650 rust-alloc collection via linear.rs 698/718 raw, 718/718 placed.
  0x4372d90 rust-core insertion sort 352/356 raw, 356/356 placed.
- Runtime logs: offline.log gives target and object FDEs, call bytes, dynamic
  slots and relocation bindings, hashes and toolchain. rings.log records
  synthetic behavior. The JSON preserves both compiler images per body.
- Test results: identical records from two builds. All 1499 single-bit
  substitutions rejected, one per byte. 18876 synthetic length/head cases
  cover the two spans and repeated-key last-value behavior. A first fixture
  incorrectly assumed rotation plus popping would retain a nonzero head.
  Rebuilding each deque and checking the physical second span fixed it.

## Scope and limits

0x3ce0cb6 calls the converter. Its 0x388e4ac call consumes 48-byte
rows through a deque iterator. 0x3dcc67c handles capacity overflow or
failed allocation, 0x3dcc720 copies the first span, 0x3dcc7c0 and
0x3dcc810 copy the remainder and groups of four. Normal and cleanup
paths both use sdallocx. Short sort at 0x388e5ca uses imported memcmp.
Length 64 instead reaches driftsort via 0x64e9218. Bulk push at
0x388e55c was placed separately in finished-bulk-placement.

These are independent placements, not one linked graph. Seven library
codegen units produce the converter and short sort. That build's nested
collector is 466 bytes. An early single-unit nested version was 715
bytes and lacked the return pointer move. A standalone Rust iterator
consumer with one unit gives the complete 718 bytes including unwind.
The converter's collector and bulk references use observed destinations,
not identity of the in-build child symbols. Tuple types represent layout
only. No native unwind table equality, full allocator, source identity or
progress gate claimed. Next connect state mutation to the ledger caller.
