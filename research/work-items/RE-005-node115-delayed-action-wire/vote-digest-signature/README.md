# RE-005 #3912 action-wire vote digest and nested signature

## Evidence

Change types: non-ui

Proof of change: inline slots 86 and 87 (tags 0xdc and 0xdd)
call 0x28ff2d0 and 0x29aba80. Both load height from body+32
at 0x28ff3a9 and 0x29abb59 before formatting the first 32
bytes as a fixed digest. Both advance by 40 and call 0x2dd30f0.
That FDE loads two groups of four limbs, calls 0x2631340 twice
and zero-extends signature+64 at 0x2dd32a1. Non-palindromic
inputs distinguish the digest from the two minimal little-endian
integer encodings. The Rust adapter requires 113 initialized
bytes including tag. No inference of signature validity or total size.

Test results: 44 tests per profile. Eight frozen parent actions agree.
Direct and delayed matches increased from 0 to 1280 across both tags,
ten height/signature patterns and 32 envelope settings. All 1920
truncation and high-tag controls rejected. The previous builder
comparison still matches after sharing fixed hex formatting.

    python3 -B research/work-items/RE-005-node115-delayed-action-wire/system-builder-fee/compare.py | diff - research/work-items/RE-005-node115-delayed-action-wire/system-builder-fee/offline.log

Next resolve the optional maxGas layout for gossipPriorityBid, slot 80.

## Reproduce

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 48ad76877afa790b39e7ae089ac1e45b0745b10f. Independent MIT Rust, unchanged lockfile.

    23a08a0c29180442c91e35082450bcdee64e83f62dc98860826faa8a94ce0421  src/node115-signed-action-four-field/src/string_record.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

From checkout root with Python, Capstone and rustc versions in offline.log.
Run the same comparison on the base source to recover before.log (summary
and first assertion only). Paths in tests.log are relative to checkout.

    q=research/work-items/RE-005-node115-delayed-action-wire/vote-digest-signature
    python3 -B "research/work-items/RE-005-node115-delayed-action-wire/vote-digest-signature/compare.py" | diff - "research/work-items/RE-005-node115-delayed-action-wire/vote-digest-signature/offline.log"
    (cd "research/work-items/RE-005-node115-delayed-action-wire/vote-digest-signature" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: offline.log and tests.log. The static comparison uses sibling
type-only-and-schedule and account-vault-records (rustc --edition=2021 -O).
It records FDE extents, helper bytes, inline table and caller xrefs,
wire bytes and SHA-256 of delayed outputs. Text VAs minus 4096 give
file offsets. Synthetic preallocated success cases only. Malformed tags
and short records test adapter policy. No captured execution, allocation
failure comparison, compiled window, masks, relocation closure or gate request.
