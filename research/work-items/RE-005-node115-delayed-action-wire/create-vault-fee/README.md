# RE-005 #3912 action-wire createVault fee omission

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1fa8693c2492c6f20cccc8f3aba22e38e610b48c. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: 0/128 successful encodings on base. Slot 7 of
0x6095dc selects 0x2bcd0bc for tag 0x8d. Call 0x2bcd121 passes
record+8 to [0x28fb6e0,0x28fba2a). At 0x28fb700 cmp/sbb selects
four or five fields in addition to type. Name and description pointer
and length pairs are at record offsets 32/40 and 56/64. The initialUsd
and nonce qwords follow at 72 and 80. At 0x28fb8ba zero skips the
entire fee. Otherwise 0x28fb8bf loads record+16 for 0x293ec10 and
its integer writer 0x25e9f10. Interpret record+8 as a canonical
0/1 option. Reject other selectors even though the target tests nonzero.

Test results: 64/64 inline and borrowed delayed pairs agreed, crossing
32 flag combinations with both fee states, including present zero,
31/32 and 255/256 byte strings. Rust matched 128/128 direct and delayed
outputs and rejected 960/960 truncation, invalid span, selector and tag
controls. tests.log records 29 passes per profile including all lengths
below 88. Next trace the isolated margin and leverage records.

## Reproduce

Linux x86-64 at repository root. Versions in offline.log. Unchanged
Cargo.lock. The existing type-only-and-schedule interpreter driver and
wei-record-dispatch/check.py compile the adapter with rustc --edition=2021 -O.
The account-vault-records probe supplies the synthetic snapshot base.

    p=research/work-items/RE-005-node115-delayed-action-wire/create-vault-fee
    python3 "$p/compare.py" | diff - "$p/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

For before.log use the same compare.py from a temporary working directory
containing the base revision's src tree and a symlink to the repository's
tools directory, with RUSTUP_TOOLCHAIN=1.95.0. Retain the version lines,
writer summary and first assertion. Tested Rust source SHA-256

    6d6d66986c1d42584853fd7ba752cfdc985f1fcb2426f020227177336bf646d3  src/node115-signed-action-four-field/src/string_record.rs

Runtime logs: offline.log contains raw ELF instructions (text offset VA
minus 4096), FDE hashes, dispatch data, MessagePack bytes and envelope
hashes. Static interpretation only, with preallocated successful writes.
No captured execution. Rejection of malformed records is adapter policy.
No compiled match, masks, relocation or helper closure, or gate request.
