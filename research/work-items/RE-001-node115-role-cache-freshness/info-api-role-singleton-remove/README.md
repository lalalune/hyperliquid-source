# RE-012 #3921 Info API guard key removal

Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bba91c66ecfeb1b2a829b5ec8fe575998a6c74ff. Component info-api.
Independent MIT probe using Rust alloc. No new dependencies.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, GNU binutils 2.42,
rustc 1.95.0. Static only. Reuse both locked offline tikv-jemallocator
0.6.0 builds or prepare them with the loop.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-role-cache-freshness
for i in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$i; done
q=$d/info-api-role-singleton-remove
python3 -B "$q/check.py" work/midec25{1,2} | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: doctor completed, aux-table and aux-child replay and manifest
checks passed. Base make verify failed on tools/gas_auction_price.py
(5a2e22f0 vs 79679c80 in RE-001-node115-record-insertion).
Base make catalogue-check reported stale research/catalogue/components.json.
Runtime logs: offline.log contains both builds, raw bytes, hashes, frame
and relocation records, opt3 mismatch and corruption checks.
Proof of change: both guard calls reach 0x1570bf0 via 0x64e10a0.
The callback supplies 0x64ffe68 and a stack string to 0x153aa70.
This previously unresolved call matches BTreeSet<String>::remove.
ELF VAs, text file offsets subtract 4096.

## Implementation and comparison

The complete FDE [0x153aa70,0x153abaa) tests the root, compares key
bytes via memcmp then length, and descends at +0x118 with height
decrement on misses. A hit invokes 0x156eeb0, tests the high-bit-only
absence niche, frees nonempty capacity and returns true. Empty root
or leaf miss returns false. A zero-capacity hit still returns true.
Set is an inferred layout. A unit-valued map also fits. The extra
take instantiation shares the occupied-entry path to prevent inlining.

Two identical opt2 release sections, 303/314 raw and 314/314 placed
using S+A-P on three compiler RELA fields only. No masks. CFA operations
match excluding nops and displayed addresses. Opt3 differs at 18
non-relocation bytes. Flipping bit zero anywhere fails equality.

## Results and limitations

Controller candidate 0x153aa70, shared rust-alloc. No gate. Occupied
entry helper is 630 vs 224 bytes, so only its call destination is
established. No allocator, libc, CIE or whole-image identity. Next
compare the enclosing key construction and lock lifecycle.
