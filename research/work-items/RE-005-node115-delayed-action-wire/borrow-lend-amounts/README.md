# RE-005 #3912 action-wire borrow and lend amounts

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

## Evidence

Change types: non-ui

Proof of change: slot 56 at 0x6096bc calls 0x28cd0b0 at 0x2bcc3ab.
Slot 74 at 0x609704 calls 0x291d2b0 at 0x2bce318. Both advance by
eight bytes. The calls at 0x28cd198 and 0x291d398 share 0x269b7b0.
The byte at action +32 or +40 selects borrow, supply, repay or withdraw
through the signed offsets at 0x5f2b60. The preceding u64 is token.

SystemBoleAction compares the dword at action +8 with 1 at 0x28cd251.
Nonzero padding at +12 leaves the result unchanged. Present wei at +16
goes to 0x25e9f10. For borrowLend, 0x291d458 compares the entire word
at +8 with 2^63. Equality yields nil despite poisoned pointer and length.
Otherwise +16 and +24 supply amount bytes to 0x25e8bf0 at 0x291d4ad.
An empty present string is distinct from nil.

Valid direct and delayed outputs improved from 0/256 to 256/256 across
128 pairs. All 1536 controls rejected, including operation 4 and 255,
invalid presence dword 257, overflow and unavailable spans. String cases
cover 0, 31/32 and 255/256. Next trace validatorL1Vote subdispatch.

## Reproduce

Linux x86-64 from repository root, crate lockfile unchanged.
Base 6448cbbc52513227c2759146bbcfac1058fc67b6. Independent MIT Rust revision fingerprint

    1440735df826a28bb63087f482eaebe3a0cdf043254ec80ba93aa9db6c15f913  src/node115-signed-action-four-field/src/string_record.rs

    p=research/work-items/RE-005-node115-delayed-action-wire/borrow-lend-amounts
    python3 research/work-items/RE-005-node115-delayed-action-wire/borrow-lend-amounts/compare.py | diff - research/work-items/RE-005-node115-delayed-action-wire/borrow-lend-amounts/offline.log
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd research/work-items/RE-005-node115-delayed-action-wire/borrow-lend-amounts && sha256sum -c MANIFEST.sha256)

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
