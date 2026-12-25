# RE-010 #3925 · Moving the child settings vector

Vaults cross-module analysis on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a2f2de31f6fe3e372489923731dea980aa135d42. MIT.

## Reproduce

From root with Python 3.12.3, rustc 1.95.0 and binutils 2.42.
Only independent std Rust runs natively, with no Cargo dependencies.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-row-growth
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

[Earlier replay](../settings-roundtrip/README.md) had spare row capacity.
[This replay](check.py) enters the same vacant entry FDE at ELF VA
0x26f6360 with length equal to capacity. It follows both 0x26f66f3 and
0x26f6731 into [0x231dc90,0x231dd79). [Raw output](offline.log) includes
FDE hashes, relocation destinations, growth and helper bytes. See the
[entry log](../settings-roundtrip/offline.log) for preceding stores.

* Count 0 or 1 goes directly to n+1. Larger tested counts request
  twice n, then n+1 on null. The doubling path caps at 2^55−1.
  Each request uses alignment 8 and stride 256. For n=27 this means
  13824 then 7168 bytes. Slots 0x64df480 (empty) and 0x64df588
  (resize) are simulated at their resolved destinations.
* After a move the helper stores the new pointer then capacity at
  0x26f6742 and 0x26f6746. The append returns new + 256*n with a
  zero initial marker. All earlier rows survive byte for byte. The
  fixture poisons the old storage immediately after copying.
* At each allocation the bucket already contains n and the table
  count is n+1. On final failure the original vector survives with
  length and capacity n. The replay stops at slot 0x64df498 with
  arguments 8 and the last requested byte size. Persistence, rollback
  and unwind effects beyond this boundary remain unresolved.
* Five isolated helper calls with synthetic sizes show 2^55−1 rows
  reach the allocator. At 2^55 and the three larger tested values
  the error descriptor starts with (1,0) without an allocation call.

## Comparison and limits

Two optimized builds of [growth.rs](growth.rs) agree. 25/25 transitions
matched across nine full lengths, including nine terminal failures.
207/207 lookups via 0x4716f00 agree following 16 moves, including
one absent key each. Four mutations to either stride, retry increment
or small-length branch diverged. Transcript SHA-256 covers concatenated
little-endian u64 results. Log rows show input length, forced failures,
two requests (zero if unused), capacity, length, table count, growth
left and row offsets in hex (all ff on miss).

Hash outputs, memcpy and allocator outcomes are supplied. No claims
for table growth, actual allocator internals, compiled identity or
normalization. No registration or gate. Next follow the exhausted table
branch at 0x26f64ac before row reservation. Base make verify passed.
Base make catalogue-check exited 2 with "Stale catalogue:
research/catalogue/byte-coverage.json; run make catalogue".
