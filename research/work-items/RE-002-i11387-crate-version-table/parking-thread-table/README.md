# RE-002 #11387 · Thread registration and table cleanup

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6670d3d45ec602add82c776f12ab49f3c804f210. Only this directory
changes. Static evidence from the two [allocator builds](../parking-table-allocator/README.md).

## Evidence

[Raw log](offline.log) first rechecks the earlier publication path.
A second Condvar wait edge at ELF VA 0x5bb4c6a through 0x64ec170
reaches ThreadData::new. Its call at 0x5bb6223 reaches the same
HashTable::new as create_hashtable. The landing path calls Box drop
at 0x5bb63e8. Drop calls and tail-jumps through the same sdallocx
slot as publication failure. The linked probes independently identify
both children and the two allocator references.

## Implementation and comparison

For each public parking_lot_core 0.9.10 and 0.9.12 jemalloc build

| FDE interval, exclusive end | Raw equal | Signed S-4-P fields | Placed equal |
|---|---:|---:|---:|
| 0x5bb6070..0x5bb63f5 | 819/901 | 28 | 901/901 |
| 0x5bb68e0..0x5bb6913 | 45/51 | 2 | 51/51 |

No masks. Both endpoints and each relocation reject individual bit
flips. All 28 thread LSDA bytes agree at 0x3fb4c8 and a flip rejects.
Placement uses observed target layout. Five location records agree
on coordinates, with different path lengths. The probe links leave
native allocator body identity and panic helper closure open.

**Constructor mismatch** at [0x5bb6460,0x5bb66ae). Both versions
emit 156 instructions with jemalloc, as does #115. The target uses
rax for the bucket base and reloads it after grow_one at +0x132.
The probes reload rcx inside the loop at +0xe8. Growth goes through
0x64ec190 to 0x5bb6920 at +0x12c versus object call +0x130.
Decoding the six call-site entries at 0x3fb4e4 and in the objects
places the corresponding landing pads at +0x215 and +0x214.
Full 590 versus 589 bytes and unequal 40-byte exception tables retained.
System allocation produces 645 bytes and a 52-byte table. No alignment
credit. Per release across these four comparisons there are zero raw
matches, two placed matches and two unequal extents.

## Reproduce

Use both fresh build trees from the allocator packet, including its
registry checks, offline Linux dependencies and Rust 1.95.0 ThinLTO
flags. Same licenses. From the repository root

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-thread-table
for n in b c; do
  python3 -B "$q/compare.py" work/table87$n >work/th87$n
done
for f in work/th87b work/th87c "$q/offline.log"; do
  sed -E 's/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g;s/\.Lanon\.[0-9a-f]{32}/.Lanon.HASH/g' "$f" >work/th87.check
  if [ "$f" = work/th87b ]; then cp work/th87.check work/th87.ref; fi
  cmp work/th87.ref work/th87.check
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both runs agreed ignoring symbol suffixes in log text. Keep existing
node115-ovf-vendor-5bb6070 and node115-thinlto-5bb68e0. No additional
coverage, unique release selection or gate. Next compare the grow_one
specialization and its allocator calls under both release locks.
