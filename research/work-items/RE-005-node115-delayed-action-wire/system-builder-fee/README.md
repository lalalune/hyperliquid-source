# RE-005 #3912 action-wire system builder approval

## Evidence

Change types: non-ui

Proof of change: inline writer 0x2bcbbf0 subtracts 134 from the tag.
Slot 70 at 0x6096f4 selects 0x2bcbe55, which passes record+8 to
0x24110d0. The load at 0x24111b0 supplies a qword to 0x25e9f10.
At 0x24111cc the body advances eight bytes before the indirect
20-byte to 42-byte formatter call at 0x241123e. The inferred fields
are unsigned maxFeeRate and a lowercase builder address. The adapter
needs 36 initialized bytes including tag, with no claim on total size.

Test results: 43 tests per profile. Direct and delayed matches rose
from 0 to 640 across ten fee boundaries and 32 settings each. All
960 controls rejected including high tag corruption in both paths.
Four parent slot 70 frozen outputs match. Next check whether the two
vote hash branches share the same fixed-width layout.

## Reproduce

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base d0664386a406af40539168add221e4cfddb713f2. Independent MIT Rust, unchanged lockfile.

    9cd132ef73d662a628243162ebdb8c46df4898c421f2d0511708ddf76c075403  src/node115-signed-action-four-field/src/string_record.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

From checkout root with Python, Capstone and rustc versions in offline.log.
Run the same comparison on the base source to recover before.log (summary
and first assertion only). Paths in tests.log are relative to checkout.

    q=research/work-items/RE-005-node115-delayed-action-wire/system-builder-fee
    python3 -B "research/work-items/RE-005-node115-delayed-action-wire/system-builder-fee/compare.py" | diff - "research/work-items/RE-005-node115-delayed-action-wire/system-builder-fee/offline.log"
    (cd "research/work-items/RE-005-node115-delayed-action-wire/system-builder-fee" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: offline.log and tests.log. The static comparison uses sibling
type-only-and-schedule and account-vault-records (rustc --edition=2021 -O).
It records FDE extents, helper bytes, inline table and caller xrefs,
wire bytes and SHA-256 of delayed outputs. Text VAs minus 4096 give
file offsets. Synthetic preallocated success cases only. Malformed tags
and short records test adapter policy. No captured execution, allocation
failure comparison, compiled window, masks, relocation closure or gate request.
