# RE-010 #3919 exchange settlement rate lookup

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 94d00f03b93e3d1f8c99044f913c09623f995165. MIT harness,
Rust alloc retains its upstream license. The parent settlement replay
supplied one rate leaf. This follows lookup through a split ring and
through internal nodes, including keys held by separators.

## Reproduce

Run at repository root with Python 3.12.3, GNU binutils 2.42 and rustc
1.95.0. The captured ELF is read only as data. Only authored probes run.

```bash
p=research/work-items/RE-010-node115-exchange-funding/settlement-rate-lookup
bash "$p/run.sh" > work/lookup.log
diff -u "$p/offline.log" work/lookup.log
```

## Evidence

Change types: non-ui

Proof of change: Inside FDE 0x4205370 the replay starts at ELF VA
0x4205517 with the current key in r14, tag constant in r12, capacity
or tag in r13, and allocation or root in r15. Stack +0x10 and +0x30
hold head or height and length respectively. Ring search 0x4551d60
returns a miss bit and logical index. Either miss or index >= length
returns to 0x42054f0. A hit folds head plus index once at capacity,
then uses stride 16 and value offset 8. For tag 2^63 the scan uses
count +0xba, keys +8, values +0x60 and children +0xc0. Equality loads
at the current depth. Height underflow skips the position. Successful
paths stop after the xmm1 load at 0x4205603. Code offsets are VA minus
4096. The actual search call runs inside the static interpreter.

Test results: Debug and release FundingBatch fixtures agreed. All 5,534
queries matched, with 2,735 exact addresses and bit patterns plus 2,799
misses. Odd keys carry fallback zeros, negative zeros, NaN payloads and
finite rates. Even keys and u64::MAX test misses. Nonempty rings use
capacity 64 with four heads. The 65-key tree has five separators and six
ten-key leaves. Full trees of 143 and 1,727 keys exercise deeper edges.
Five instruction changes affecting payload offset, wrap equality, miss
handling, child choice and value addressing changed their witnesses.

Runtime logs: [offline.log](offline.log) records FDEs, instructions, hashes,
controls and the full lookup stream digest including synthetic locations.
A direct release wrapper spans 291 bytes, an extent mismatch. Two checked
ThinLTO builds separate the search body. Both match all 289 bytes at each
of 0x24c7360 and 0x4551d60 with no masks. Swapping identical callees fails
both displacement checks. These are already registered alloc windows.
No additional registration or gate proposed.

## Limits

The synthetic layouts exercise read fields only. Parent links, allocator
state and the distribution of keys produced by a real promotion are
unverified. The caller setup is contracted, with no whole-caller match.
Next follow the actual promotion builder into the lookup fixture and
check the resulting separator keys at 65 entries.
