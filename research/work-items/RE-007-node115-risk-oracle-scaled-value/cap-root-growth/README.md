# RE-007 #3916 · Risk oracle cap root growth

Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 460416115f874f49e44090435297114bab1f4e47 supplies the MIT static
fixture and Rust probe in ../cap-leaf-split. That packet stopped with
room in the parent. This one fills all twelve leaves and the root.

## Reproduce

From root with Python 3.12.3, GNU readelf -rW, Capstone 5.0.7, Rust
1.95.0 and existing Cargo.lock. Only independent Rust runs natively.

    p=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-root-growth
    (cd "$p/../cap-leaf-split" && sha256sum -c MANIFEST.sha256)
    python3 -B "$p/replay.py" >work/root3916
    cmp work/root3916 "$p/offline.txt"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml --target-dir work/i3916/test-ring
    python3 -m unittest tests.test_risk_oracle_scaled_value_115

## Evidence

Change types: non-ui

Test results: 1 Rust and 5 Python tests passed. Two offline release
archives and probe outputs agreed. The earlier baseline catalogue check
failed at byte_progress.py:390 requiring pinned comparison evidence.

Proof of change: From ELF VAs 0x2c4efa0, 0x55bbaf0 and 0x55bc580
+0x2bd through +0x3a5 the same insert chains as cap-leaf-split now
reach the full-parent branch at 0x1c8a150 or 0x4c3bce0 plus 0x3a0.
The child index tests at +0x4a0, +0x5f0 and +0x5f6 select which
old separator rises. With 143 even keys and root keys 24 through 264
in steps of 24 the observed result is

| Child index | New root key | Old root length | Right length |
|---|---|---|---|
| 0–4 | 120 | 5 | 6 |
| 5 | 144 | 6 | 5 |
| 6 | 144 | 5 | 6 |
| 7–11 | 168 | 6 | 5 |

Allocation requests via 0x64df480 → 0x6355830 are 280, 376 and
376 bytes in order. The old root becomes child zero, the new internal
sibling child one. Height changes from one to two and count to 144.
The check traverses all 13 leaves, both internal children and the root,
including every live parent pointer and child index.

Runtime logs: [offline.txt](offline.txt) records imports, archive hashes,
caller, rank, tag, new root key, parent and leaf lengths, copy count and
static/Rust row hashes. Controls precede the FDE bounds, body hashes
and visited instruction bytes. Decoder-only INC RAX → INC RDX at
+0xa17 leaves height one at rank 72. Storing AX instead of CX at
+0xa93 leaves right child index zero at rank 60. All six rejected.

## Implementation and comparison

864/864 ordered logical maps agree with stage_cap for 144 vacant
ranks, present and clear tags, three callers. Same nonzero fixture
encoding and x86_115 allocation and copy assumptions as the sibling.
The Rust map need not have the same physical tree shape.

## Results and limitations

No normalization, new registration or gate. No allocator body, unwind
or full caller identity claim. Next check occupied internal separators
for replacement return values and preservation of the saturated tree.
