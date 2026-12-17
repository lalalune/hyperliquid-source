# RE-004 #3913 — fill writes into retained compact volume maps

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 97297ce5a244182e1a21ba3eaa60e9a424496170. MIT. Rust
src/node115-fee-active-scaling/lib.rs at this change
4d1ee2cc77758a74f8b67c801e2529a85447a23e99ead083d98364bb781fe299.

## Reproduce

Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42, rustc 1.95.0 LLVM
22.1.2 on Linux x86-64. From the repository root at this revision.
Static ELF inputs and synthetic state only. Only Rust fixtures run natively.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/compact-fill
s=src/node115-fee-active-scaling/lib.rs
python3 -B $q/check_book.py | diff -u $q/offline.log -
python3 -B $p/volume-ring/extent.py | diff -u $q/bodies.jsonl -
rustfmt --edition 2021 --check "$s" "$q/driver.rs"
clippy-driver --edition=2021 --crate-type=lib -D warnings "$s" -o work/check3913.rlib
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot fill-pricing/check_price priced-dispatch/check_call fill-volume/check_volume volume-ring/check_ring; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -
done
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: the previous ring replay ended after writing a test
delta. CompactVolumes now implements VolumeLedger for FillVolume::apply
using the retained per-user and aggregate rows. The independent replay
continues from FillInput::dispatch, comparing ledger cells, diagnostics,
totals, all active keys and both words of every row, and the exit.

Runtime logs: [offline.log](offline.log) contains the #115 ELF VA bytes,
FDEs, fixture and output digests, traces and controls. Within the caller
[0x3c10000,0x3c1128e) the replay follows both direct call pairs in
the same stack and heap as the fill. The record at R13 passes from
0x3c10f86 to 0x3c10f8e. The returned address plus RBX times eight
selects the word at 0x3c10f93. At 0x3c110c7 and 0x3c110cf R14
holds the aggregate record. The writes at 0x3c110e8 and 0x3c110fb
use the two words starting at the returned address.

## Implementation and comparison

Wrapped inputs use capacity 67 and starting heads 66, 65 and 64.
The ledger resolves each 20-byte identity once per lookup against
the same backing record. With aliasing, price 12000001, key 0, marker
0 and initially empty rows, a first insertion takes 19 in one lane.
The second side finds the same key and writes 19 in the other.
Totals change from [100,1] to [138,79]. Aggregate words become [19,39].
At conversion the oracle observes the moved deque through the argument
of 0x3cd63de or 0x3cd2f7e. For comparison it reads those saved rows
as the logical pre-conversion map. Earlier writes remain visible.
P and G mark those user and aggregate boundaries.

[bodies.jsonl](bodies.jsonl) replays volume-ring's two whole search
builds on the current source. Only source hashes changed. No new
byte identity, masks, dependency or gate proposed.

## Results and limitations

Test results: 1,800/1,800 traces matched at opt0 and opt3, with
1,548 returns, 108 user and 144 aggregate promotion stops.
There were 1,188 insertions and 780 hits. All 264 repeated lookups
hit, including 180 after insertion. Flipping the user key changed
552 traces, flipping the aggregate key changed 996, suppressing
the aliased peer changed 564. Seven focused tests and sixteen prior
log comparisons passed. On the previous rebase at 4d133a1b7 the
shared catalogue check exited 2 with "Stale catalogue: README.md".
No shared files were edited.

The outer Rust BTreeMap indexes resolved identities only. ResolveUser
is a missing input boundary. No outer table layout or allocation
behavior inferred. As in fill-volume the replay supplies hash and user
entry results, normal distribution and release, and returning diagnostics.
No tree conversion, allocation failure, unwinding or whole-body claim.
Next resolve promotion of 64 compact rows through 0x3880090 and
0x387df20, including the subsequent tree entry search.
