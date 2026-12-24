# RE-001 #3929 · Driver owner after scheduler release

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Replayed on a8b56be2788ac44d10efae9c9bed46b83695a96a.

## Reproduce from repository root

```sh
d=research/work-items/RE-001-node115-entry-start/driver-owner-5ce8b70
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/driver25 && cmp work/driver25 "$d/offline.txt"
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU readelf 2.42,
rustc 1.95.0. Two identical rustc --edition=2021 --crate-type=cdylib
-O --emit=obj driver.rs builds and rustc --edition=2021 --test driver.rs.
Only stubbed synthetic tests execute. No Cargo dependencies.

## Evidence

Previously driver-thread-5ce7c90 compared only the outlined thread cleanup.
Replay checks its full log including the scheduler call at ELF VA 0x5ce8746
via 0x64e17e0. The enclosing finalizer FDE [0x5ce8b70,0x5ce8d9f)
clears rows at allocation+72 before releasing nonzero capacity times 16.
Both normal and exceptional paths use slot 0x64ecb90 for the optional
+152 field. Its exception routes to +0x14e then the outlined thread
cleanup. A failure inside the inline first thread finalizer instead
lands at +0x129 and continues with the packet, avoiding a second detach.
+104 cleanup precedes mandatory +48 and nullable +208/+224 releases.
The weak decrement at +8 guards a 272-byte release.

## Comparison and limits

offline.txt records 487/559 raw bytes equal, 559/559 after 24 checked
PLT32/GOTPCREL placements at observed destinations, zero masks.
All eight normal unwind edges checked, LSDA 80/80 bytes identical.
Same object also reproduces the existing thread window 100/118 raw,
118/118 placed and LSDA 28/28. One bit flipped per byte fails equality.
27 synthetic cases include null, shared and final counts and injected
panics. Assumes initialized live fields and valid counts. Field names
are interpretations. The two local forwarding functions model call
boundaries only. Their bodies, allocator, actual thread execution and
linked ELF remain open. Existing w2-thinlto windows overlap both bodies.
No additional registration or gate requested. Next resolve the +152
callback and its unwind ownership at 0x5ce8a90.

make verify passed on 60ec7a248f. make catalogue-check reported stale
research/catalogue/byte-coverage.json on both bases before staging.
