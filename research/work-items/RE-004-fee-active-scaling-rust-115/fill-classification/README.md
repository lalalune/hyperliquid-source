# RE-004 #3913 — classification before ledger selection and clone

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 90bf4f13c131d38e2c7dcbde7b778b90d74c5caf. MIT.

## Reproduce

Repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
LLVM 22.1.2. Static decoding with synthetic memory, only Rust runs.

```sh
mkdir -p work
set -eo pipefail
p=research/work-items/RE-004-fee-active-scaling-rust-115
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -; echo "$x passed"
done
q=$p/fill-classification
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: previously fill_route required the caller to supply
stack +12. FillClassification::route in src/node115-fee-active-scaling/lib.rs
now derives this flag and exposes the earlier bounds failures. The driver
connects fill_amount, classification, route, ledger and row clone. The
oracle starts at 0x3c102ba within [0x3c10000,0x3c1128e) and follows the
decoded caller through 0x3c10aa0 or the first earlier exit. It intercepts
calls, including supplying the mode and the two probe results.

Runtime logs: [offline.log](offline.log) contains ELF VA bytes, constants,
helper edges and FDEs, trace samples and full stream digests. P and Q mark
entry and linked probe keys. B gives failing index and length. L, O, A, C,
E and D use fill-ledger's lookup, overflow, allocate, copy, error and gross
conventions. The last pair gives final ledger words on distribution paths.

## Implementation and comparison

At 0x3c10463 index must be below count even for a later kind 2 skip.
The first word of the 32-byte row is compared unsigned against a tree
at state +0x210. Fixtures exercise null, internal and leaf hits and misses
through all three children. Rust assumes a valid tree represented as
sorted keys. Hits bypass both maps. On miss, zero entries select only
the current user. One entry compares +8 directly. For larger counts
0x3ed2180 supplies a low-bit presence tag and index. A miss ignores the
index. A hit reads +16 at stride 24 after checking the index.

When the second count is at least two, that value feeds 0x3ed2280.
Only a present out-of-range index branches to 0x3c11240. Both bounds
failures here pass location 0x6493b30. A returning linked probe,
including a miss, clears the flag just like a tree hit. The later ledger
lookup uses row +8. Probe answers are synthetic, including intentionally
inconsistent indices for local error paths.

## Results and limitations

Test results: edition 2021 opt0 and opt3 each matched 1512/1512 traces
(two selectors, two tree states, seven keys, nine map fixtures and six
caller paths). Using row +8 for classification changed 776. Accepting
the linked count as a valid index changed 80. Seven focused tests and
ten earlier replays passed. Baseline make doctor, verify and catalogue-check
passed. No new dependencies, native comparison, masks, registration or
gate. No helper implementation, invalid tree handling, or unwind claim.
Next recover the mode producer at 0x3d4e450 and check the returned byte
against scaling and classification outcomes.
