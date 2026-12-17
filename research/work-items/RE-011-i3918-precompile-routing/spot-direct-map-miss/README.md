# RE-011 #3918 direct 0x0808 map misses before membership reads

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5a3253c934e424d4895c21dab21b7f1d69e8224b.

## Reproduce

From the repository root at this packet revision with logged tools
and offline dependencies, run only the independent reconstruction.

```sh
p=research/work-items/RE-011-i3918-precompile-routing
q=$p/spot-direct-map-miss
bash "$q/replay.sh" >work/miss.log && diff -u "$q/offline.log" work/miss.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log use the absolute q in a separate base checkout with
work/ present. The included fixture functions did not change.

```sh
cargo build -q --locked --offline --manifest-path src/evm/Cargo.toml
rustc --edition=2021 "$q/oracle.rs" -L dependency=src/evm/target/debug/deps --extern evm=src/evm/target/debug/libevm.rlib -o work/evbase
python3 "$p/spot-book-median/vectors.py" | work/evbase
```

## Evidence

Change types: non-ui
Test results: 27 tests per debug and release build plus prior admission, callback, context and exclusion oracles. The context oracle warns about an unused fixture function.
Proof of change: src/evm/src/precompiles.rs now requires token memberships only after direct map hits. src/evm/tests/spot_dense.rs checks changed keys, unavailable key versus value, missing book, encoded ID and final gas.
Runtime logs: before.log shows 65536 mismatches. offline.log includes FDEs, ELF VA bytes, relocation records, input hashes and two local ABI rows per build. First is the exclusion regression and second is this map comparison, each with zero mismatches.

## Observation and interpretation

Within 0x3c11570..0x3c118d7, zero at state+0x68 or singleton
inequality at 0x3c1162b goes to the local book at 0x3c1184d.
The value at row+16 is loaded only after a hit. The second count
at +0xf8 and singleton key at row+0x98 have analogous exits at
0x3c116a8 and 0x3c116c4. Both multi-entry lookups test AL bit 0
before using RDX. See ../spot-dense-state for key comparisons at
0x3ed21ff and 0x3ed2303. Only the hit path reaches 0x3c11754
through 0x64e9620.

The oracle distributes 32768 ../spot-book-median register-trace
vectors over eight miss paths and both indices with missing token
storage. These cover empty, singleton and two-row misses in either
map plus singleton reverse hits followed by empty or singleton pair
misses. A reverse key at the last readable qword tests skipped value
access. Each case checks decoded and context ABI results.

Multi-entry maps still require complete unique dense records and
consistent native indices. Native probing, malformed-pointer behavior,
allocation and compiled identity remain open. No masks, registration
or gate. Next isolate encoded pair misses before reverse resolution.

At the base revision make verify passed. make catalogue-check exited
2 with "Stale catalogue: README.md; run make catalogue". Shared
generated files were untouched.
