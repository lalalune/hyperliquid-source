# RE-004 #3913 — spot mode and the first credit lookup

Fees. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2843bd1724309b0ab993db51e0b5543e388f94fe. MIT.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 edition 2021. Only the Rust comparison runs natively.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/spot-fill
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -; echo "$x passed"
done
python3 -B $q/check_spot.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: fill-classification injected the mode. FillMarket::prepare
in src/node115-fee-active-scaling/lib.rs now takes the post-replacement base,
derives the mode and propagates failures before routing. See also the assets
comparison RE-004-i3908-spot-meta-and-px-diff and RE-004-order-host-checks-115.

Runtime logs: [offline.log](offline.log) gives ELF VAs, bytes, FDEs, GOT
edge, examples and input/output hashes. The static trace starts at
0x3c102ba in [0x3c10000,0x3c1128e). R15 was formed at 0x3c10047 as state
+16. The direct call at 0x3c102c0 enters [0x3d4e450,0x3d4e558). Thus its
table pointer and length are state +24/+32. Its tree uses state +0x300
and child pointers at node +112. A first-word hit returns 1 (divide by
five). A miss calls through 0x64e4ec8 into [0x3c07600,0x3c077a0) with
state +88. This puts the set at +528 and both map probes at +88/+232,
the same fields tested again starting at 0x3c1047f.

## Implementation and comparison

The fallback returns 0 on an entry miss without a set hit. Both nonzero
results map to 2 at 0x3d4e52c. This permits reusing current_only for
the zero test, including linked bounds failure, without reconstructing
the distinction between successful fallback bytes. The second probe is
observable and remains separate. P/Q denote entry/linked probe keys.
S/F/B distinguish local spot bounds, fallback and later classification
bounds. S is a helper-local control with a short table, precluded by
the caller entry check on stable state. Successful traces compare saved
scaled and credit words, skip or ledger key and first user (0 for none).
Hash and map calls use synthetic returns including invalid hit indices.

## Results and limitations

Test results: opt0 and opt3 matched all 756 traces each. Selecting the
second word for mode changed 360, reversing fallback changed 220.
Seven focused tests and eleven earlier packet replays passed. Baseline
doctor and verify passed. The baseline catalogue check reported stale
shared README.md at 2843bd172. The earlier success report used a stale
status file before that check finished. No new dependency, masks,
native identity, registration or gate. Valid sorted sets assumed.
The mode set uses its tree representation here. Ring layout, lookup
bodies, actual ledger mutation and unwind are outside this comparison.
Next derive the input base from the fill header and both key sets.
