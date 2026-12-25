# RE-002 #11387 · Does the parking table distinguish core releases?

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cd02edb0c5c12fec352006e3871865e18e697813. Only this packet changes.

## Evidence

The [WordLock comparison](../parking-core-wordlock-linux/README.md)
left both public releases possible. The [earlier link](../../RE-002-node115-parking-lot-link/README.md)
already covers node115-thinlto-5bb6400. Here two independent Cargo
graphs test allocator sensitivity at that exact FDE, ELF VA
[0x5bb6400,0x5bb645f). [Offline log](offline.log) records two calls
from Condvar wait at 0x5bb476a and 0x5bb4a5f through 0x64ec158 and the
corresponding linked calls in all four cdylibs.

The constructor receives 3 and null at 0x5bb640b. A locked cmpxchg
at +28 attempts publication via HASHTABLE (slot 0x64ec148). On failure
the code conditionally releases capacity times 64 with flags 6, then
releases 32 bytes with flags zero. Both calls through 0x64df4a0
resolve to 0x635de30. Its full FDE hash agrees with the native
_rjem_sdallocx record. Both probe slots name that same routine in
their own links. Native probe body equivalence remains open.

## Implementation and comparison

For each of parking_lot_core 0.9.10 and 0.9.12 with parking_lot 0.12.3,
system allocation gives a 77-byte body calling free twice. With locked
tikv-jemallocator 0.6.0, 85/95 raw object bytes match, then 95/95
after four signed S-4-P placements using target layout, no masks.
Zero raw, two placed matches and two extent mismatches across four
candidates. Separate flips at both endpoints and each field reject.
The constructor at 0x5bb6460 remains 590 target bytes versus 589
with jemalloc and 645 with system allocation. No release selection,
whole-link attribution, additional coverage or gate. Next isolate
the constructor mismatch and its landing pad.

## Reproduce

Use make fde-index and the two registry archives documented in the
WordLock packet. From repository root with the offline cache and Rust
1.95.0, run the following. The two fresh consumer trees share a locked
allocator build. Temporary manifests omit test dependencies (the first
offline attempt lacked bincode), unused feature forwarding and non-Linux
target dependencies. The resulting cfg and unused-import warnings
do not change enabled features. Rust sources stay unchanged. Dependencies
retain MIT or Apache-2.0 and bundled jemalloc terms. Static only.

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-table-allocator
for d in work/table87b work/table87c; do
  bash "$q/build.sh" "$d" work/jc11387
  python3 -B "$q/compare.py" "$d" >"$d.result"
  sed -E 's/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g' "$d.result" >"$d.check"
  sed -E 's/17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?/HASH/g' "$q/offline.log" | cmp - "$d.check"
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both runs agreed after ignoring build-directory-dependent symbol suffixes
in log text only. No executable or captured image was run.
