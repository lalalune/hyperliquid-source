# RE-004 #3913 — retain promoted volume rows across both fill sides

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f0d7c9f8f77e9e453f4d1a4fcbed9b0b0555ec5e. MIT.
src/node115-fee-active-scaling/lib.rs at this change
26e615f146de91202da225c0e38b259dab931db24c3f7dad597f76168f3cb5bb.

## Reproduce

From repository root at this revision on Linux x86-64. Python 3.12.3,
Capstone 5.0.7, GNU binutils 2.42 and rustc 1.95.0 LLVM 22.1.2.
Only the independent Rust fixtures run natively.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/tree-fill
python3 -B $q/check_fill.py | diff -u $q/offline.log -
python3 -B $p/tree-volume/extent.py | diff -u $q/bodies.jsonl -
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
s=src/node115-fee-active-scaling/lib.rs
rustfmt --edition 2021 --check "$s" "$p/tree-fill/driver.rs"
clippy-driver --edition=2021 --crate-type=lib -D warnings "$s" -o work/check3913.rlib
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot fill-pricing/check_price priced-dispatch/check_call fill-volume/check_volume volume-ring/check_ring compact-fill/check_book tree-volume/tree; do
python3 -B $p/$x.py | diff -q $p/${x%/*}/offline.log -
echo "$x passed"
done
echo passed
```

## Evidence

Change types: non-ui

Proof of change: compact-fill stopped on a 65th key. IndexedVolumes
implements VolumeLedger for both representations. UserVolume now accepts
either index with its existing compact default. The first and second
fill sides resolve the same identity to the same mutable index.

Runtime logs: [offline.log](offline.log) records VA bytes, FDEs, calls,
event counts, sample state and fixture digests. The static replay extends
compact-fill through both conversions in tree-volume on the caller stack.
In [0x3c10000,0x3c1128e), the 0x3c10f86 and 0x3c10f8e calls resolve
the address used with RBX at 0x3c10f93. Calls at 0x3c110c7 and
0x3c110cf return the aggregate pair. Each returned pointer is checked
against an in-order walk or wrapped deque read before continuing.

The scaled store at 0x3c110e8 follows its overflow call at 0x3c1119d
when that call returns. The raw overflow call at 0x3c111c5 precedes
0x3c110fb. Stopping the replay at the raw call therefore observes the
scaled store and the previous raw value. IndexStop::Diagnostic records
this callback boundary. No target unwind behavior inferred.

## Implementation and comparison

540 synthetic fills combine both selectors, shared and distinct identities,
three marker bytes, five keys including both signed extrema, three initial
size triples and three initial value / diagnostic policies. All rows use
nonzero signed keys, with deque capacity 67 and heads 66, 65 and 64.
Comparison includes dispatch effects, diagnostic order and old values,
user totals, representation, sorted active keys and both words per key.
For the shared identity with price 12000001 and key 1, both lanes receive
19 and totals become [138,79]. The new aggregate pair contains [19,39].

[bodies.jsonl](bodies.jsonl) rechecks the unlinked Rust alloc conversion
twice on this source. The 397-byte body still differs from each 413-byte
target FDE. No masks, placement, new dependencies or registration.

## Results and limitations

Test results: 540/540 traces matched opt0 and opt3, with 504 normal
returns, 12 scaled stops and 24 raw stops. There were 288 user and
288 aggregate promotions. All 72 repeated tree lookups reused the same
value address. Changing either lookup key affected 540 cases each,
suppressing scaled diagnostics affected 24 and writing before reporting
affected 72. Seven focused tests and eighteen prior comparisons passed.

The outer user lookup, successful allocations, copies, distribution and
release remain supplied boundaries. ZeroKey is a Rust input boundary,
not a target error. No claim about demotion, allocation failure,
downstream unwinding or full gates. Next resolve the below-32 reverse
transition at 0x3cd625d and its aggregate counterpart, including the
order of conversion versus hit selection after removal.

At f0d7c9f8f make catalogue-check exited 2 on stale README.md.
No shared files edited.

Additional integration check at origin/main 4164817b8 with this Rust
source: all three incoming tests in tests/adversarial_115.rs passed via
rustc --test --edition=2021 linked against the independent rlib.
Replay after integration with cargo test --offline --locked
--manifest-path src/node115-fee-active-scaling/Cargo.toml.
