# RE-004 #3913 fees | Selecting volume rows before the scaled fold

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base afc6ca8996d8cb2cba10c410edd2222af4c0184e. Independent Rust implementation, static ELF VA observations and inferred table names.

## Evidence

Change types: non-ui

Proof of change: Previously the single-user model required resolved lane pairs. Now src/node115-fees/src/vlm.rs accepts typed row slices, the two initialized miss values and a bucket resolver for multi-row tables. Full FDEs in offline.log show 0x561dc1c calling 0x4716be0 and 0x561dd33 calling 0x4716cc0. Both skip probing at counts 0 and 1. Singleton equality uses 16+4 bytes, two pcmpeqb, pand and a full mask. Indexed paths hash via 0x4717440, probe via 0x3ee6740 or 0x3ee69c0 and use the qword before the returned pointer. Unsigned index >= count branches to the indirect bounds call through 0x64df620. Null results select initialized defaults at 0x64fda80 and 0x64fd958. No assumption that these defaults are zero.

|Table|Stride|Key start|Scaled|Raw|
|---|---:|---:|---:|---:|
|Perp|152|128|80|88|
|Spot|112|88|64|72|

Runtime logs: offline.log records all bytes, tool versions and synthetic results. tests.log records crate tests, previous segmented replay and focused repository checks. From repo root with Python assertions and the locked path dependencies run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/indexed-user-rows/replay.py
cargo test --offline --locked --manifest-path src/node115-fees/Cargo.toml -q
python3 research/work-items/RE-004-node115-vlm-accounting/segmented-fold/replay.py
python3 -m unittest tests.test_fees_vlm_accounting_115
```

Test results: 26/26 Rust traces compared with loads extracted from the target on synthetic byte ramps. Includes 20 one-byte key mutations, an exact match, two indexed hits, a miss and two raw headroom cases. Both invalid bucket controls panic. Empty tables and singleton matches/misses skip the resolver. Rust tests live in src/node115-fees/tests/indexed.rs.

## Limits

No execution of captured artifacts. Only Rust tests run. The panic models bounds failure, excluding diagnostics and unwind identity. Multi-row hashing, probe internals, initialization, pointer ownership and ABI are unresolved. No compiled Rust comparison, masks, two-build identity, registry or gate request. Next trace how 0x560f1f8 constructs its leading and middle keys and uses the result.
