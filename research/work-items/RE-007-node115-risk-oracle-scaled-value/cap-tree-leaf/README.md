# RE-007 #3916 · Oracle cap insertion into nonfull tree leaves

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e77603796c620a67329671d6995683eeb45c0064. The sibling cap-stage
used an inferred ordered-map result at insert+0x3d9. This packet follows
the call through return for a height-one tree at the 32-entry threshold.

## Reproduce

From repository root on Linux x86-64 using the existing Cargo.lock,
Python, Capstone and Rust versions logged in offline.txt, and GNU readelf

    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-tree-leaf
    python3 "$d/replay.py" >work/leaf-check
    cmp "$d/offline.txt" work/leaf-check
    cargo test --offline --locked --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml --target-dir work/i3916/test-ring
    python3 -m unittest tests.test_risk_oracle_scaled_value_115
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: One Rust and five Python tests passed. The replay reproduced
the log exactly. Baseline catalogue-check failed at tools/byte_progress.py
line 189 with Overlapping/out-of-bounds relocation field. No registry edits.

Proof of change: From +0x2bd to +0x3a5 in the following ELF VA callers,
the static model checks the exact sequence of function entries. Present
caps first visit 0x4485840 via slot 0x64e7ca0. Clears skip it.

| Caller | Insert | Vacant entry | Leaf |
| --- | --- | --- | --- |
| 0x2c4efa0 | 0x2dbefa0 | 0x26d55d0 | 0x1c8a150 |
| 0x55bbaf0 and 0x55bc580 | 0x4dd3d10 | 0x51f4750 | 0x4c3bce0 |

At leaf+0x23 the unsigned comparison separates lengths below 11.
For ten keys and local rank i below ten, two memmove calls via 0x64df568
shift 8*(10-i) key bytes starting at +184+8*i, then 16*(10-i)
value bytes starting at +16*i. Append skips both. The leaf length at
+274 becomes 11, map count at map+24 becomes 33 and RAX returns 2.
Changing JBE to JB at leaf+0x45 suppresses both moves at rank nine,
losing key 20 in all three traces. Mutations affect only decoder input.

Runtime logs: [offline.txt](offline.txt) contains FDE bounds and hashes,
selected instructions, import, build hashes, then caller, insert, rank,
tag, moves (destination, source, size) relative to leaf and SHA-256 of
static and Rust rows. Zero represents absent among nonzero fixture caps.
Corruption lines include both complete row sequences.

## Implementation and comparison

Independent MIT probe calls stage_cap in src/node115-risk-oracle-scaled-value.
Two offline release archives and probe outputs agreed. All 198 comparisons
passed across 33 vacant ranks, two tags and three callers. Synthetic tree
separators 22 and 44 divide three ten-key leaves. Replay checks child and
parent links and traverses every live row after return. Only the Rust
probe runs natively. x86_115 models target instructions and uses snapshot
copies for memmove. Rust internal tree shape is unconstrained.

## Results and limitations

No normalization, new byte window or gate. Names are inferred. Excludes
asset resolution, full leaves, allocator behavior, unwind and full caller
identity. Next resolve the split pivot and parent update at length eleven.
