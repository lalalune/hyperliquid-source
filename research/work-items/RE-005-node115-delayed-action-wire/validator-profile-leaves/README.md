# RE-005 #3912 action-wire validator profile leaf encoding

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 5bd06cf6ec40dcde29dd57688e24e324adb0bb8d. Independent MIT Rust in
src/node115-signed-action-four-field/src/delayed.rs tested at SHA-256
baff4f01f7490b5703ec37cfd00560d5d86b625df74229dc8d75e5afa41fa98a.

## Evidence

Change types: non-ui

Proof of change: slots 30 and 46 dispatch the 105 and 40 byte records
to 0x29acf90 and 0x29ad750. Both reach 0x23cbaa0 and the profiles
sequence at 0x220b550. At 0x220b6bd the iterator 0x238cb30 decrements
its remaining length, reads a u16 at node+538 and returns a key at
node+48*i (0x238cd01). The normal call at 0x220b6ab passes it to
0x2699d20. The latter loads a qword and two 20-byte spans at +8 and +28,
formats them with two literal hyphens (0x447160), then calls 0x25e8bf0.
The observed wire item is a single decimal and two lowercase 0x addresses
joined with hyphens, independent of map mode. Field meaning remains open.

Runtime logs: offline.log contains raw ELF VA disassembly, FDE hashes,
jump table data, synthetic inner bytes, delayed hashes and tool versions.
Text offsets are VA minus 4096. Only the rebuilt Rust runs. Static
interpretation compares inline and borrowed delayed envelopes before
checking direct and delayed Rust. No captured execution or signing.

Test results: before.log retains the baseline summary and first failure.
For 1, 2, 6 and 11 keys the result improved from 0/32 to 32/32.
All 208 adapter controls rejected (short record, high tag byte,
pointer outside snapshot, inconsistent count and excessive height).
tests.log records 77 passing tests in each profile with path redacted.

## Reproduce

Run from root with the existing lockfile. The type-only-and-schedule
driver builds account-vault-records/probe.rs with rustc --edition=2021 -O.
For before.log use the base crate and retain writer pairs and AssertionError.

    p=research/work-items/RE-005-node115-delayed-action-wire/validator-profile-leaves
    python3 "$p/compare.py" >work/leaves.log
    cmp "$p/offline.log" work/leaves.log
    s=src/node115-signed-action-four-field
    cargo test --manifest-path "$s/Cargo.toml" --offline --locked
    cargo test --manifest-path "$s/Cargo.toml" --offline --locked --release
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Limits

limit.log preserves the unsupported pinsrw at 0x1689495 when using
[0,127,128,2**32,2**63,2**64-1] for n. Decimal outputs above 999 remain
unverified. Snapshot checks are adapter policy. No allocation failure,
compiled byte comparison, masks, relocation or helper closure, whole ELF,
registration or gate claim. Next verify internal separators and child edges.
