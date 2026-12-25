# RE-010 #3925 · Child settings insertion at simultaneous capacity

Vaults, Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source base 5bd06cf6ec40dcde29dd57688e24e324adb0bb8d. MIT.

## Reproduce

Repository root, Python 3.12.3, binutils 2.42, rustc 1.95.0.
Only the independent std Rust model runs natively.

```sh
p=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-dual-growth
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" | cmp - "$p/offline.log"
```

## Evidence

Prior [index](../settings-index-growth/) and [row](../settings-row-growth/)
tests left one allocation spare. [Replay](dual.py) now follows the caller
from ELF VA 0x285cc57 through 0x285cfab to 0x285d01d or an error call.
[Log](offline.log) gives FDE hashes, relocations, call bytes and records
of bucket count, failure mode, in-place flag, allocator events and final
72-byte descriptor hex. Free offsets are relative to old controls.

With k rows at capacity in 4/8/16/32/64 buckets and all hashes colliding,
the old index is released with k entries in its replacement. At both
row requests via 0x26f66f3 and 0x26f6731 the entire replacement already
matches the k+1 entry output of [index.rs](../settings-index-growth/index.rs)
including zero-seeded unused slots. Row length remains k. Mode -1 stops
before replacement. Mode 2 stops at 0x26f67a7 with the same pending
descriptor and unchanged rows after requests for 512k and 256(k+1)
bytes. No later rollback or unwind inferred.

## Implementation and comparison

Two optimized Rust builds agree. Static interpreter supplies hash results,
memory primitives and allocator outcomes. Successful moves poison old rows.
Modes 0 and 1 install respectively 2k and k+1 capacity. All 20 successful
joins preserve prior rows and write marker 1, actor payload, cached hash
and child at the returned 256-byte slot. All 10 forced stops matched.
Changing the first stride or retry increment independently failed checks.

## Results and limitations

Cases=30 passed=30 rejected_mutations=2. No compiled match, masks,
registration or gate requested. Next test whether the newly installed
child is found on a second update when retry left no spare rows.
