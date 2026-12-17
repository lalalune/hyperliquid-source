# RE-004 #3913 fees | Physical first levels in both valuation paths

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fc589f794ccd11b4b31e301e6f02c5f03abdfb5d. Independent MIT Rust in
src/node115-fees/{src,tests}/spot_levels.rs exported from src/lib.rs.

## Evidence

Change types: non-ui

Proof of change: previously Book required two supplied signed keys.
Book::from_record now selects both from 288-byte records and referenced
allocations. See spot-books for the median caller and spot-members for
the singleton route. ELF VA 0x38d27a9 calls 0x46df360 on record +168.
The paired helper at 0x469f493 starts the same read inline. Both advance
32 bytes for side two. A nonempty deque subtracts capacity from head
once on unsigned >= then forms two slices with 136-byte stride. Only
the first key at offset zero contributes, even when zero. The two
neg/cmovs sequences yield magnitudes including signed minimum.

The overflow of neg at 0x46df379 identifies the high-bit-only sentinel.
0x37c5dd0 reads remaining count from iterator +64, follows +1512 left
edges by height on initial descent and returns leaf +1416 for index
zero after testing +1506. This suggests a B-tree. Only nonempty valid
left spines are modeled. Null root with positive count, invalid height,
empty or overfull selected leaves and malformed ring headers are outside
the contract. Rust errors are snapshot diagnostics. No target panic or
corrupt pointer behavior inferred.

Runtime logs: offline.log has versions, source hashes, complete three FDE
disassemblies, then left/right modes, actual and expected magnitudes.
From repository root with Python assertions enabled

```sh
q=research/work-items/RE-004-node115-vlm-accounting/spot-levels
python3 "$q/replay.py" >/tmp/levels.log && cmp /tmp/levels.log "$q/offline.log"
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Test results: tests.log has 68 Rust and five Python passes. Static instruction
interpretation from 0x46df360 to 0x46df5a7 and 0x469f493 to 0x469f723
includes the tree calls. Both agree with debug and release on 144/144
synthetic cases each. Modes 0,7,8 are empty, 1 through 6 vary ring
wrap and head, 9 through 11 use heights 0 through 2. Only visited
fields are populated. Forcing head zero changes 80/144 ordinary results.
Five invalid backing controls also passed. make verify passed at base.
make catalogue-check reported stale shared README.md, left untouched.

No captured execution, compiled byte comparison, normalization, registry
or gate request. Next carry physical books through the member and volume
lookups without requiring unrelated backing.
