# Native gossipPriorityBid option and IP span

## Evidence

Change types: non-ui

Proof of change: slot 80 at 0x60971c reaches 0x2bcc107, skips
the tag and calls 0x2915520. The slotId load at 0x29155f9
uses body+40. IP pointer and length at +24/+32 feed 0x25e8bf0.
At 0x29156b9 only the first dword is compared with one.
Equality sends body+8 to 0x25e9f10, otherwise 0x291571b
writes nil. Infer Option<u64> with padding. The adapter requires
canonical selectors and 56 bytes including tag, preserving raw IP bytes.

Test results: 45 tests per profile. Across ten slot and IP cases,
both options and 32 envelope settings, direct and delayed matches
rose from 0 to 1280. All 4480 short, high-tag, selector and span
controls rejected. Next examine slot 84 role selection.

## Reproduce

RE-005 #3912 action-wire, Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base a4ce210795efb3f82c29bad11af9ebb7c134b202. Independent MIT Rust. Source after change and lockfile

    8887b1e649dcd8b9ed102d04534be75d22281a72fce05e2b2e6804275894f8bd  src/node115-signed-action-four-field/src/string_record.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

From checkout root using versions in offline.log, run

    python3 -B research/work-items/RE-005-node115-delayed-action-wire/priority-bid-gas/compare.py | diff - research/work-items/RE-005-node115-delayed-action-wire/priority-bid-gas/offline.log
    (cd research/work-items/RE-005-node115-delayed-action-wire/priority-bid-gas && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: tests.log (checkout prefix removed) and offline.log.
Run the comparison with base Rust for before.log (summary and first mismatch).
Sibling type-only-and-schedule drives the static target model and
account-vault-records probe (rustc --edition=2021 -O). ELF text VAs
minus 4096 give file offsets. Log includes FDE hashes, arm and helper
bytes, caller xrefs, four frozen parent actions, inner bytes and delayed
hashes. Synthetic success paths only. Rejections are adapter policy.
No captured execution, allocation failures, compiled comparisons,
normalization, relocation closure or gate claims.
