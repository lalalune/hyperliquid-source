# RE-005 #3912 action-wire user modification flag domains

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

## Evidence

Change types: non-ui

Proof of change: slot 63 at 0x6096d8 calls 0x2d3c1b0 at 0x2bcd03b.
The cUserModify payload begins after the eight-byte tag. It holds a
32-byte chain ID, nonce, chain and mandatory boolean. At 0x2d3c303
and 0x2d3c35e the writer selects the bytes at action +48 and +49
before emitting the nonce from +40 at 0x2d3c42e. Slot 65 at 0x6096e0
calls 0x290a7d0 at 0x2bcd524. evmUserModify needs only action +8.
0x290a8c0 compares against 2 for nil. False and true emit c2 and c3.
Both forms preserve usingBigBlocks in named mode.

Valid direct and delayed results improved from 0/320 to 320/320 across
160 writer pairs, including all four chain selectors and nonce width
transitions. All 1376 adapter controls rejected. Next resolve operation
and optional amount in borrowLend.

## Reproduce

Linux x86-64 from repository root, crate lockfile unchanged.
Base 385596de8e3831d8d1c0ac583192e4671a04d5b3. Independent MIT Rust revision fingerprint

    583eaf4c721456b84e572341b61d6c55e50f5329e8329e00870c2e5ae3798972  src/node115-signed-action-four-field/src/string_record.rs

    p=research/work-items/RE-005-node115-delayed-action-wire/user-modify-flags
    python3 research/work-items/RE-005-node115-delayed-action-wire/user-modify-flags/compare.py | diff - research/work-items/RE-005-node115-delayed-action-wire/user-modify-flags/offline.log
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd research/work-items/RE-005-node115-delayed-action-wire/user-modify-flags && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log records SHA-256, tool versions, ELF VAs,
.eh_frame intervals, disassembly, wire bytes and outer digests. Subtract
4096 for text file offsets. The calls at 0x27559fb and 0x2755d56 use
the action at delayed +16 through 0x2bce570 and 0x2bcbbf0. Synthetic
records cross all 32 combinations of keys, readability and envelope flags.
Only reconstructed Rust executes. The sibling type-only-and-schedule driver
uses static instruction interpretation and account-vault-records/probe.rs
via wei-record-dispatch/check.py (rustc --edition=2021 -O).

Test results: before.log extracts the summary and first assertion from
compare.py against base. Two separate optimized builds produced identical
offline.log output. tests.log records both Cargo profiles with root redacted.
Adapter controls include truncation and high tag bits. Invalid selector
rejection is an adapter constraint, outside target valid-input comparisons.
Only preallocated successful writes measured. No compiled-byte comparison,
masks, allocation failure, full helper/data/relocation closure or gate claim.
