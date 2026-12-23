# RE-010 #3925 · Ownership across reclamation at the creation call

Vaults, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0441bc7e567ab0ffe5b6bc9332c6a4e3606ba77a. MIT. Static only.

## Reproduce

Repository root, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0,
standalone std. Only the independent Rust index model is compiled and run.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/reverse-reclaim-owner
(cd "$d" && sha256sum -c MANIFEST.sha256) && bash "$d/run.sh"
```

## Evidence

Previously the standalone reclaim comparison stopped at reserve return.
Here owner.py enters at ELF VA 0x366aa68, checks the full rebuilt index
against ../reverse-reclaim/reclaim.rs at 0x3ece870, then checks the
subsequent insert or replacement and queries both readers on that heap.
See offline.log for exact FDE bounds, ../reverse-insert/raw.txt for
caller and writer, ../reverse-growth/raw.txt for reserve and relocation
and ../reverse-readback/raw.txt for readers. All three dumps replay.

0x366aa79 calls 0x47159b0 on table+72. Zero allowance at 0x3ece865
forces reserve before the duplicate search. For the [14,30] case row 1
starts at the home bucket, swaps with row 0 and moves again. Matching
row 1 still returns index 1. The old owner tail at row+44 goes to
out+25, then row+28..44 goes to out+9. Stores at 0x3eceb51 and
0x3eceb5a replace the owner. By the time 0x366aa83 branches to
0x366ac25 the reclaimed descriptor persists with unchanged length
and restored allowance, and both readers see the new mapping in this
snapshot. In the absent case length increases, allowance falls by one
and control reaches 0x366aa89.

## Results and limits

9/9 transitions (three absent, six duplicate), 105 owner and nine
missing query pairs agree, including exact candidate order, result
bytes and read-only state. Each create line gives bucket count, live
positions by row, duplicate index or None, exit VA, raw caller result,
final index digest and probe order. Query lines give key, candidate
indices, status and raw master result. No masks. Two Rust builds agree.
An initial uniform prior owner hid a one-byte tail displacement. With
distinct bytes the tail, replacement offset and caller comparison
mutations all fail as logged.

Hashes fixed at (53 << 57) + 30, memmove modeled as in reverse-reclaim,
synthetic tombstones, spare row capacity. Reader calls are offline
observations at the stop points, not asserted later calls by creation.
No new window registration, code identity, rollback or gate claim.
Next trace the assertion handoff and its unwind coverage at 0x366ac25.
