# RE-004 #3913 — retained volume trees below 32 entries

Fees and volume, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 9b1490441f3cebfab3a5b52007f1e4ba166f0c91.
src/node115-fee-active-scaling/lib.rs at this change
e083647b35007c4474c698e139275711923ac6f114bb9cb27d8797f8d56d23c1.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0 LLVM 22.1.2. Only independently built
fixtures run natively. No captured process or network.

```sh
mkdir -p work
set -eo pipefail
p=research/work-items/RE-004-fee-active-scaling-rust-115
s=src/node115-fee-active-scaling/lib.rs
rustfmt --edition 2021 --check "$s" "$p/tree-fill/driver.rs"
clippy-driver --edition=2021 --crate-type=lib -D warnings "$s" -o work/check3913.rlib
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot fill-pricing/check_price priced-dispatch/check_call fill-volume/check_volume volume-ring/check_ring compact-fill/check_book tree-volume/tree tree-fill/check_fill; do
python3 -B $p/$x.py | diff -q $p/${x%/*}/offline.log -
echo "$x passed"
done
echo passed
cargo test --offline --locked --manifest-path src/node115-fee-active-scaling/Cargo.toml
q=$p/tree-shrink
rustfmt --edition 2021 --check $q/driver.rs
python3 -B $q/shrink.py | diff -u $q/offline.log -
python3 -B $p/tree-volume/extent.py | diff -u $q/bodies.jsonl -
sha256sum -c $p/MANIFEST.sha256 $p/tree-volume/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: VolumeIndex::entry formerly kept every tree. It now moves
all rows into a deque before searching if the tree contains 0 through 31
rows. A miss at 31 leaves a deque of 32. A hit at 32 keeps a tree.

Runtime logs: [offline.log](offline.log) retains the #115 static instruction
projection, including caller VAs 0x3c10f86 and 0x3c110c7, FDE extents,
raw instructions, slot resolutions, taken calls and fixture hashes.
At 0x3cd6257 and 0x3cd2df7 the signed negation overflow flag identifies
the 1<<63 tag. Both combine it with unsigned count < 32. Calls at
0x3cd62f7 and 0x3cd2e97 enter [0x3db76c0,0x3db7931) and
[0x3dd4200,0x3dd4471) respectively. Both consume via 0x390e190.
The projected iterator reads key +0xb8+4i and two words at +16i,
writing 24-byte rows. Both searches then call 0x4551c20.

## Implementation and comparison

Synthetic null roots, single leaves and one-level trees use distinct
values and parent links. For each size 0..33 every occupied position
and gap is queried, followed by a repeat, i32::MIN and i32::MAX.
The replay checks returned addresses against a separate in-order walk,
updates both words, compares representation and length at every step
and compares all final rows. The tree-volume runner accepts additional
verified indirect targets and an allocation callback for this path.
Successful allocation, moving resize and libc copies are supplied.
For converted trees only the final deque allocation remains live.
Each path converted 1,024 times. Both growth calls at 0x4548889 and
0x4545c29 reach 0x43bbf00 via distinct deque helpers. These three
dependency windows already have foundation registrations.

[bodies.jsonl](bodies.jsonl) repeats the promotion comparison from two
rustc builds with this source. Both whole alloc bodies still differ,
397 vs 413 bytes, unlinked and unmasked. No new dependencies.

## Results and limitations

Test results: 1,156/1,156 four-operation sequences matched both projections
at opt0 and opt3. Thresholds 31 and 33 broke 63 and 65 cases respectively.
Disabling conversion reproduced the old behavior and broke 1,024 cases.
The historical tree-volume comparison and tree-fill trace are retained.
No claim about removal, allocator or unwinding behavior, corrupt trees,
full byte identity or any progress gate. Next check fill diagnostics
before and after conversion with aliased identities. At this base
make catalogue-check exited 2 on stale shared README.md.
