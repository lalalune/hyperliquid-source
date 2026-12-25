# RE-012 #3921 Shared role cache row destructor

Component info-api, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 094b568c5bef2108e9023ec4404817bcd19fcde1. MIT comparison.
Static only. The dependency remains under its own license.

## Reproduce

From repo root with offline locked dependencies, GNU binutils 2.42,
Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0 on Linux x86-64.

```sh
d=research/work-items/RE-001-node115-role-cache-freshness
bash "$d/info-api-role-teardown/build.sh" work/mirow1
bash "$d/info-api-role-teardown/build.sh" work/mirow2
p=$d/info-api-role-row-drop
python3 "$p/compare.py" work/mirow1 work/mirow2 | cmp - "$p/offline.log"
```

## Evidence

Change types: non-ui
Runtime logs: offline.log includes both object bodies, tool versions,
lock digest, complete FDE extents from readelf, target bytes, references,
data records, placed bodies and differences. No executable was run.
Test results: two fresh locked release ThinLTO builds using the sibling
teardown harness and role-put Address and Record types produced identical
lru 0.16.3 Drop sections. This uses the same raw body as the existing
0x24e7690 comparison. The shared owner calls a different address.
Proof of change: the sibling shared-drop packet stopped at the call.
ELF VA 0x5a8bec8 computes owner +0x6c0, passes it in rdi and calls
0x4ecece0 at 0x5a8bed2. Compare through 0x4ecee4a exclusive.
Text VA minus 4096, relro minus 8192, rodata VA equals file offset.

## Implementation and comparison

The nine object operands use S+A-P with the actual signed addends.
The two header loads address one 32-byte record at 0x649d610. Target
RELATIVE points to 16 empty controls at 0x450150. Both location records
(0x649eb50, 0x649ebc8) match including line and column and relocate to
the same 70-byte terminated hashbrown path. Copies need not be unique.
GOT destinations resolve to 0x635de30 twice, memset via GLOB_DAT once,
and 0x1681da0 twice. Symbol roles are inferred from the compiler references.
This checks the release sites for rows and the two sentinels, without
proving the allocator or panic implementations.

## Results and limitations

One unmatched dependency body. 311/362 raw and 347/362 after placement,
zero masks. Both builds differ throughout offsets 78 through 92 inclusive.
Target computes the mask before loading the saved control pointer and
forming the next group address. Rust reverses these instruction pairs.
They use disjoint registers, neither changes flags, and only one reads
memory (a saved stack slot). No internal jump enters the sequence.
On valid stack inputs the same state reaches offset 93. Replay checks
each pair verbatim in its observed order and rejects a bit change at
each byte and all nine shifted destinations. No reordered output credited.
Base make verify passed. make catalogue-check reported stale
research/catalogue/components.json. No registry or gate request.
Next compare row addresses, scan termination and sentinel order on
synthetic tables including sparse groups and the empty table.
