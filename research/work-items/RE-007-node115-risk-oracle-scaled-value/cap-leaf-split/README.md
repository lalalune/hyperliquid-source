# RE-007 #3916 · Risk oracle cap leaf promotion

Linux x86-64 #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 567ffcacd41c2400d9ce47544eec4f38877bd59e. Extends cap-tree-leaf
beyond the ten-key limit. MIT probe of stage_cap using the existing lock.

## Reproduce

From root, Python 3.12.3, Capstone 5.0.7, GNU readelf -rW, rustc 1.95.0.
Only independent Rust runs natively. Keep Python assertions enabled.

    p=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-leaf-split
    python3 "$p/replay.py" >work/res3916
    cmp work/res3916 "$p/offline.txt"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml --target-dir work/i3916/test-ring
    python3 -m unittest tests.test_risk_oracle_scaled_value_115

## Evidence

Change types: non-ui

Test results: 1 Rust and 5 Python tests passed. Two offline release builds
and probe runs agreed. Baseline catalogue-check fails in byte_progress.py
line 390 requiring hash-pinned comparison evidence.

Proof of change: For 35 even keys, three full leaves and separators 24
and 48, every odd insertion preserves the ordered rows and increments the
count to 36. At ELF VA 0x2c4efa0+0x2bd through +0x3a5 the path reaches
0x2dbefa0 → 0x26d55d0 → 0x1c8a150. The corresponding ranges at
0x55bbaf0 and 0x55bc580 reach 0x4dd3d10 → 0x51f4750 → 0x4c3bce0.
The leaf comparisons at +0x53 and +0x14a select these old separator
indices and final lengths, confirmed by reading back each tree.

| Local rank | Old index promoted | Left | Right |
|---|---|---|---|
| 0–4 | 4 | 5 | 6 |
| 5 | 5 | 6 | 5 |
| 6 | 5 | 5 | 6 |
| 7–11 | 6 | 6 | 5 |

Changing the first threshold from 5 to 6 in decoder input leaves five
entries on the left at rank five instead of six. The initial hypothesis
of five on the left at rank five failed against the unmodified target.

Runtime logs: [offline.txt](offline.txt) gives import records, release
hashes, caller, rank, tag, promoted key, copies (destination and source
relative to original root, size), static and Rust row hashes, controls,
FDE bounds and hashes with all visited instruction bytes.

## Implementation and comparison

216/216 comparisons across three callers, two tags and 36 ranks.
Static x86_115 checks links, child indices, lengths, promoted key, return
tag and ordered rows against Rust logical output (zero denotes absence
for nonzero fixtures). Allocation via slot 0x64df480 → 0x6355830
is modeled as fresh storage, 280 bytes for the sibling. Imported copies
use snapshots. Rust allocation shape is unconstrained.

## Results and limitations

No masks, identity claim or registration. Allocator internals, unwind,
asset resolution and whole callers remain open. Next trace overflow
at the parent comparison +0x39c and growth of a new root.
