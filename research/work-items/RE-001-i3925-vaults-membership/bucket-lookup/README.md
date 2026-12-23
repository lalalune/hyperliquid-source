# RE-010 #3925 · Reverse bucket lookup for packed ledger writers

Vaults, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3cc674c6c0a7e756a68e7cf2844563cc42ff0ecd. MIT.

## Evidence

Change types: non-ui

Proof of change: before.txt shows the missing Movement::lookup_bucket in
src/node115-vault-weight-update/membership.rs. The logical amount lookup
returns a value and short-circuits singleton tables. The packed writer
needs the bucket end and reverse row index even for a single entry.

Runtime logs: see results.txt and sibling occupied-balance/target.txt
(rechecked verbatim). ELF VA calls 0x4472f1b and 0x447dbbb pass context+120,
hash and a key/rows/count descriptor to FDE [0x3ee6740,0x3ee687c).
The high seven bits select lanes, low masked bits start each group.
0x3ee6798 consumes the lowest matching lane first. At 0x3ee67b7
the word preceding controls minus eight times the wrapped slot selects
a 152-byte row. Bounds precede the two comparisons at offsets 128/144.
0x3ee6810 tests for FF only after exhausting tag matches, then increases
stride by 16. 0x3ee6849 selects the bucket end or zero.

Test results: 28 tests and 6480 static cases per debug/release build.
2160 each for hit, miss and out-of-range candidate across all lanes,
16/32/64/128 slots, all probe depths, starts 0/n-1/n-7 and tags 0/63/127.
Synthetic controls include collisions, deleted bytes, wrap and empty
before a hit. Compare 103680 bytes of returned address/index pairs,
encoding the checked bounds call at 0x3ee6869 as MAX/0. Mutating tag
shift or either key load changes 2880/2160/2160 results respectively.

## Reproduce

From root with make fde-index output, default linker. Baseline requires
the base object and fails with E0599.

~~~bash
d=research/work-items/RE-001-i3925-vaults-membership
bash "$d/bucket-lookup/baseline.sh"
bash "$d/occupied-balance/target.sh" | diff "$d/occupied-balance/target.txt" -
bash "$d/bucket-lookup/check.sh"
~~~

Offline interpretation only. Detached slices, cycle cutoff and None on
malformed storage are adapter policy. Arithmetic panic paths, unwinding,
small tables below 16 slots and allocation remain unverified. No compiled
comparison, masks, registration or gate. Next join the writer hash and
bucket probe to occupied membership and balance updates.
