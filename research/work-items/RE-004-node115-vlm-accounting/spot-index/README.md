# RE-004 #3913 fees | Physical lookup before spot valuation

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base e3698b4c04888352cb07809e6799127df3f83d0c. Independent MIT Rust
in src/node115-fees/src/spot_index.rs and spot_index/tests.rs, exported by lib.rs.
Reuses the MIT node115-u64-key-hash source and RE-014 interpreter.

## Evidence

Change types: non-ui

Proof of change: the previous logical scan finds the same occupied key in all
448 snapshots. Indexed valuation now honors three independent indices. The
64 full hits suppress the price. 192 misses permit a direct price 37 and
convert 199 to 73. 192 invalid candidates stop before reading the price.

ELF VA 0x3bf61d0 passes +88, +160 and +304 tables through 0x47172c0
and 0x3ed2180 twice then 0x3ed2b10. The last comparison uses stride 120,
key +112 and value +48. The other two use 24, +8 and +16. Candidate
indices come from reversed words before the controls. The target checks
the row bound before comparing the key. Errors project panic edges.
Synthetic tables deliberately stress same-tag collisions, deleted lanes,
wrapping and an empty before a hit, including unreachable rows.

Runtime logs: offline.log contains full FDE ranges, raw bytes, versions,
source hashes and per-case results. tests.log contains the focused suite.
From repository root run with Python assertions enabled

```sh
p=research/work-items/RE-004-node115-vlm-accounting/spot-index
python3 "$p/replay.py" >/tmp/reidx && cmp /tmp/reidx "$p/offline.log"
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Test results: 55 Rust and five Python passes. Prior spot-routes replay matched.
All 448 Rust traces agree with interpreted hash results and a static scalar
projection of the SIMD masks. Checking empty first changes 256 outcomes.
This is a branch model, not instruction interpretation of the SIMD probes.
The one-cycle bound on malformed full tables is defensive. Slices assume
valid backing and a mask derived from bucket count. No machine-code match,
normalization, native execution, registration or gate requested. Next connect
the pair reader at 0x3c11570 to this path.
