# RE-004 #3913 — reclaim deleted volume buckets on a vacant fill

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference f7889387f6ba2450e0b0960db0bc94aef647f160. MIT.
Independent src/node115-fee-active-scaling/lib.rs at this increment
91e9779a4723300a0f7a714941a70b82fbf9967d5f543386248cd298ef00dd54.

## Reproduce

Repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42 and rustc 1.95.0 LLVM 22.1.2. No new dependencies.

```sh
set -eo pipefail
mkdir -p work
d=research/work-items/RE-004-fee-active-scaling-rust-115
s=src/node115-fee-active-scaling
q=$d/sparse-reserve
python3 -B $q/check.py | diff -u $q/offline.log -
readelf -rW artifacts/node/115/hl-node | grep 00000000064e6340
rustfmt --edition 2021 --check $s/lib.rs $q/driver.rs
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo clippy --offline --locked --manifest-path $s/Cargo.toml -- -D warnings
python3 -B tests/test_fee_active_scaling115.py
for r in user-probe/probe mapped-fill/caller; do python3 -B $d/$r.py | diff -u $d/${r%/*}/offline.log -; done
sha256sum -c $q/MANIFEST.sha256 $d/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: VolumeTable::resolve previously stopped at Rehash
on every zero-budget EMPTY insertion. FillVolume::apply_mapped now
continues through the sparse arm, including relocation and a new search
for the insertion slot. Prior fees-ledger-push-115 models dense resize.
Its Python model_push always replaces the table on reserve and cannot
supply sparse expectations.

Runtime logs: [offline.log](offline.log) includes VA calls, complete
find, entry, push and reserve FDE bytes and the constant at 0x454f80.
Push at 0x3ec7b64 uses ff15d6e76102. readelf reports
00000000064e6340 0000000000000008 R_X86_64_RELATIVE 3ee1cc0.
Reserve [0x3ee1cc0,0x3ee2461) branches at 0x3ee1d13 when
items + 1 <= capacity / 2. The compare and OR at 0x3ee1e45
convert live controls to 128 and special controls to 255.
0x3ee1f34 reads the hash at 112 * index + 80. Relative groups
at 0x3ee1fa4 decide retention. Otherwise an empty destination
takes a copy at 0x3ee2040, a pending one exchanges at 0x3ee200a.
The source index is checked again after exchange.

## Implementation and comparison

Static decoded instructions via ledger_maps_115 and ledger_push_115
with synthetic state, 30000 steps per function for the largest
collisions, modelled memory helpers and panic stops. Only Rust fixtures
run natively. Compare slot words including stale values, mirrored
controls, budget, count, identity, hash, default volume and return
or bounds argument. No padding or pointer identity comparison.
Synthetic tombstones exercise the reserve contract independently of
whether a particular deletion sequence occurs during live fills.

## Results and limitations

Test results: 224/224 at opt0 and opt3. 144 returns, 80 invalid
row indices reaching Location 0x647a8e0 after control conversion.
45 traces keep a slot, 48 move and 22 exchange (overlap possible).
Strict threshold, exact-slot retention and dropping displaced indices
break 120, 43 and 22 traces respectively. The initial suffix-only
survivors missed all swaps. Keeping an early collider exposed them.

No new machine-code match, masks, window registration or gate requested.
Dense table replacement, allocation failure, cleanup after panic and
hash generation remain outside this comparison. Next resolve the
other side of 0x3ee1d13 and compare the replacement table.
