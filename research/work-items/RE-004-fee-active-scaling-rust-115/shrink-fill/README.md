# RE-004 #3913 — which volume trees convert before a diagnostic stop?

Fees and volume, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 1eaeeada2104ba5859a882bd74a328f6eb53289f.
Independent implementation src/node115-fee-active-scaling/lib.rs
e083647b35007c4474c698e139275711923ac6f114bb9cb27d8797f8d56d23c1.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, binutils
2.42, rustc 1.95.0 LLVM 22.1.2. Only independent Rust fixtures run
natively. The captured ELF is read as data.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/shrink-fill
python3 -B $q/caller.py | diff -u $q/offline.log -
python3 -B $p/tree-fill/check_fill.py | diff -u $p/tree-fill/offline.log -
rustfmt --edition 2021 --check $p/tree-fill/driver.rs
sha256sum -c $p/MANIFEST.sha256 $p/{tree-shrink,tree-fill,shrink-fill}/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: tree-shrink established entry behavior separately.
This replay starts at 0x3c10000 in [0x3c10000,0x3c1128e) and carries
the priced fill through both tree conversions on the caller stack,
including the bypass at 0x3c10c7a and partial writes at diagnostics.
The tree-fill runner now accepts retained trees and user or lane stops.
Its original 540 promotion traces still reproduce byte for byte.

Runtime logs: [offline.log](offline.log) records VA bytes, FDEs, slots,
entered edges, input and output hashes and sample states. The caller
branches on carry at 0x3c10f60 and 0x3c10f72 before 0x3c10f86 selects
the user entry. A stop at 0x3c11010 occurs after that selection.
The aggregate entry call at 0x3c110c7 precedes both carry tests at
0x3c110e2 and 0x3c110f5. The injected stop is at the diagnostic call
boundary. No inference about actual diagnostic termination.

## Implementation and comparison

The fixture flag 8 selects three starting trees and equal total seeds
in the Rust driver. It is absent from node data. Both selectors, shared
and distinct identities, two marker bytes, four signed key patterns and
three size triples each run ten price, seed and stop combinations.
Comparison covers events, both ledger cells, totals, representation and
every key and word, including untouched trees. Samples 7 and 9 show the
below-threshold and exactly 1,000,000 paths. With sizes 31/32/31,
sample 7 leaves both user trees intact and converts the aggregate.
Sample 9 converts the first user and aggregate. Sample 6 stops on raw
aggregate overflow after key 2 scaled rises from 18446744073709551579
to 18446744073709551598. Raw remains 18446744073709551593.

## Results and limitations

Test results: 960/960 matched at opt0 and opt3 with 644 returns and
316 stops (96 user scaled, 96 user raw, 31 lane zero, 13 lane one,
40 aggregate scaled and 40 aggregate raw). 658 user and 484 aggregate
conversions occurred. Repeated user lookup revisited 212 deques and
104 unchanged tree addresses. Suppressing conversion broke 616 traces,
writing before reporting broke 204, flipping the lane broke 416 and
excluding equality at key lookup broke 96.

Existing helper contracts for outer resolution, allocation, copies,
distribution and release remain supplied. No new dependencies, compiled
placement, normalization, registration or gate. The whole promotion
comparison remains in tree-shrink/bodies.jsonl. Next trace physical
user resolution at 0x3c10f4c into 0x4717fb0 before the totals writes.
