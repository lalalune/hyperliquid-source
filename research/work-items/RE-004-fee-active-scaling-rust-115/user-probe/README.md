# RE-004 #3913 — physical volume user probe and vacant entry

Fees and volume, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae12707b7837c1585e996ffa0b18c26db27fe92e. MIT.
Independent src/node115-fee-active-scaling/lib.rs at this change
48c09675127caccf201060a97298db7cee298cd26ded3907c5106bbff7efbf4c.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
LLVM 22.1.2 on x86-64 Linux. Only independently compiled fixtures
execute natively. No new crates or target execution.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/user-probe
s=src/node115-fee-active-scaling
python3 -B $q/probe.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check $s/lib.rs $q/driver.rs
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo clippy --offline --locked --manifest-path $s/Cargo.toml -- -D warnings
python3 -B tests/test_fee_active_scaling115.py
sha256sum -c $q/MANIFEST.sha256 $p/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: IndexedVolumes requires pre-resolved identities and
stops on a missing user. VolumeTable::resolve now consumes the hash
and physical controls and returns the selected vector index, inserting
a default user on a miss with spare capacity. Both fill paths use
find at VA 0x3c10cf2 and 0x3c10ee7 then entry at 0x3c10d4c and
0x3c10f4c. Entry calls push at 0x471800b.

Runtime logs: [offline.log](offline.log) records direct calls, complete
FDE bytes for [0x3ee69c0,0x3ee6aec), [0x4717fb0,0x4718056) and
[0x3ec7a90,0x3ec7f05), input/output digests and counterexamples.
Existing ledger_maps_115 and ledger_push_115 instruction interpreters
share logical table state across their separate arenas. The harness
translates the returned bucket pointer to a slot and back, supplies
the entry record and reads the actual return pointer or panic arguments.
It checks the default 80 bytes including both dangling pointers at
+8 and +40. Rust projects only the active volume index and totals,
hash and identity. No padding, inactive index representation or pointer
identity comparison.

## Implementation and comparison

Hash tag candidates precede EMPTY termination in each group. A miss can
reuse an earlier deleted slot without spending growth. Index overflow
at 0x647aa78 leaves the control and mirror installed. A bucket past
the vector end fails at 0x647a850 during probing, or 0x6493b60 after
appending if the old item count was too large. A smaller count can
select a prior row despite the append. These are synthetic inconsistent
states for distinguishing branch order. No claim of reachable corruption.

## Results and limitations

Test results: 720/720 at both opt0 and opt3, comparing index or stop,
all controls, bucket words, budget, count and row identities/hashes.
504 returns and 72 each of probe bounds, entry bounds and item overflow.
Substituting vector length broke 216, ignoring the key tail broke 564,
linear probing broke 168. The original 600 cases with up to 49 contiguous
occupied slots failed to reject linear probing. Limiting that prefix to 33
and adding 128 buckets exposed the difference.

No allocation, rehash, hash computation, caller execution, machine-code
match, normalization, registration or gate requested. Layout rejection
and capacity boundaries are model stops. Next carry the selected row
from the caller through both totals and the signed key entry.
