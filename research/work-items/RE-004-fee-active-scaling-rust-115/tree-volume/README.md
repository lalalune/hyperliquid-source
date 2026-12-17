# RE-004 #3913 — volume promotion and retained tree entry

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1733d82ac45b69a8231eeb19d0b8f29f264f0a55. MIT. Source
src/node115-fee-active-scaling/lib.rs at this change
7ba71dd0c7070fc4145ac0370531f3bc5989b4e7f6320395451e9e1eb020bafe.

## Reproduce

From repository root at this change on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0 LLVM 22.1.2.
Only independent Rust fixtures run natively. No captured process.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/tree-volume
python3 -B $q/tree.py | diff -u $q/offline.log -
python3 -B $q/extent.py | diff -u $q/bodies.jsonl -
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
s=src/node115-fee-active-scaling/lib.rs
rustfmt --edition 2021 --check "$s" "$p/tree-volume/driver.rs"
clippy-driver --edition=2021 --crate-type=lib -D warnings "$s" -o work/check3913.rlib
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot fill-pricing/check_price priced-dispatch/check_call fill-volume/check_volume volume-ring/check_ring compact-fill/check_book; do
python3 -B $p/$x.py | diff -q $p/${x%/*}/offline.log -
echo "$x passed"
done
echo passed
```

## Evidence

Change types: non-ui

Proof of change: compact_volume stops before transferring a full deque.
VolumeIndex now completes conversion, vacant insertion and later occupied
or vacant lookups. Existing compact boundary API remains reproducible.

Runtime logs: [offline.log](offline.log) records FDE ranges, VA bytes,
indirect slots, taken calls, sample state, fixture and result digests.
The static instruction model follows the user call at 0x3cd63de into
[0x3880090,0x388022d) and aggregate at 0x3cd2f7e into
[0x387df20,0x387e0bd). Both call 0x3db6ea0 to linearize the deque.
Sort slots 0x64e93d0 and 0x64e90d0 lead to different helpers. Bulk
builders 0x354ebc0 and 0x357ed30 use signed 32-bit keys at node+0xb8,
count at +0xe6, children at +0xe8 and 16-byte values from offset zero.
The outer tag becomes 1<<63 followed by root, height and count. The
replay checks the actual returned address against an independent in-order
walk after each operation, including after leaf splits via 0x34bbbc0
and 0x34e08c0. It mutates both words through that address.

## Implementation and comparison

The zero test at 0x354ed5f and lookahead at 0x354ed97 are consequential.
Inserting 1 into 64 rows starting at -128 with step 4 leaves 33 rows
in both projections. The zero at index 32 terminates bulk loading.
This is a corruption control. NonZeroI32 is an inferred domain restriction,
not proof of an upstream type. Valid runs use keys -126 through 126 by 4.
Four deque heads times all 65 insertion gaps exercise hits at capacity,
repeated inserts and signed extrema. Each trace compares representation,
length, selected words before every update and all final keys and values.

[bodies.jsonl](bodies.jsonl) compares two repeatable rustc builds of
alloc BTreeMap FromIterator against both whole FDEs. 397 versus 413
bytes, differing from offset zero. Unlinked, no masks, no placement.
No new Cargo dependencies.

## Results and limitations

Test results: 260/260 eight-operation sequences matched each path at opt0
and opt3. Late promotion and wrong defaults each changed all 260.
Seven focused tests and seventeen prior replay comparisons passed.
Successful allocation, deallocation and libc copies are supplied at
the recorded slots. No allocator identity, invalid map semantics, unwind,
tree shrink, caller-level promotion or full byte gate claimed.
Next connect promoted rows to aliased user and aggregate fill writes.

At base 1733d82ac make catalogue-check exited 2 with stale README.md.
Shared catalogue files remain unchanged.
