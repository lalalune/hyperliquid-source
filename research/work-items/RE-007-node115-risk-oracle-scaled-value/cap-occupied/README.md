# RE-007 #3916 · Occupied oracle cap returns and writes

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4c618eafc32cef1c965b38b014049c6c21353391 tested vacant ranks
on a full tree. Here the same height and occupancy have 143 hits.
Uses the sibling cap-leaf-split replay's image, call map and FDE logger.

## Reproduce

From root using Python 3.12.3, Capstone 5.0.7, GNU readelf and Rust 1.95.0

    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-occupied
    python3 -B "$d/check.py" >work/occupied
    cmp work/occupied "$d/offline.txt"
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml --target-dir work/i3916/test-ring
    python3 -m unittest tests.test_risk_oracle_scaled_value_115

## Evidence

Change types: non-ui

Test results: 1 Rust and 5 Python tests passed. Two offline release
builds using the crate lockfile gave equal archives and Rust output.
Static replay reproduced the log. Repository checks run separately.

Proof of change: ELF VAs 0x2c4efa0 → 0x2dbefa0 and 0x55bbaf0,
0x55bc580 → 0x4dd3d10, from caller+0x2bd to +0x3a5. Present inputs
visit 0x4485840 via 0x64e7ca0 first. Insert+0x36b branches on equality
to +0x383, skipping the child load at +0x379 for multiples of 12.
Other keys take that load once. At +0x393 and +0x396 RAX and RDX
receive the prior tag and payload. Stores at +0x39a and +0x39d
replace both words, including the fixture payload for a clear. No
allocation or copy hooks enabled. All 32 header bytes and 6656 bytes
covering the root, children and gaps agree with a single pair replacement.

Runtime logs: [offline.txt](offline.txt) lists caller, key, old and new
tags, logical previous value, static and Rust SHA-256 over that row
including the full ordered map. Zero denotes clear among nonzero caps.
FDE bounds, body hashes and visited instructions follow. Decoder-only
displacement changes at key 132 substitute the tag for the previous
payload or overwrite the new tag. All six controls detected.

## Implementation and comparison

MIT probe calls stage_cap and requires an occupied return for every
case. 1716/1716 comparisons agree across three callers, four transitions
and all slots. The raw inactive payload is checked only in the static
model. Rust tree layout and inactive words are unspecified.

## Results and limitations

Only independent Rust executed. No byte normalization, registration,
whole-caller identity, unwind or gate claim. Next compare the two
vacant-entry callees and resolve their outgoing call and data edges.
