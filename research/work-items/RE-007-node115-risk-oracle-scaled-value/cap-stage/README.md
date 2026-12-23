# RE-007 #3916 · Resolved oracle cap staging

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2c805381113feb492106d1a1f7125d14f4204835. MIT Rust in
src/node115-risk-oracle-scaled-value/src/lib.rs. The sibling tree-cap-callers
stopped before insertion. Foundation RE-001-node115-alt-l1map-insert
already compared both insert bodies with stand-in types. This binds their
layout and threshold decisions to the three risk callers.

## Reproduce

From root with existing Cargo.lock and Python, Capstone and rustc versions
in offline.txt, run

```sh
d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-stage
python3 "$d/replay.py" >work/stage-check
diff -u "$d/offline.txt" work/stage-check
cargo test --offline --locked --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml
python3 -m unittest tests.test_risk_oracle_scaled_value_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: One Cargo and five Python tests passed. Baseline make doctor
passed. Baseline make verify failed on unrelated packet file digest
src/node115-agent-erase-state/nonce.rs.
Baseline make catalogue-check failed with overlapping target windows.

Proof of change: Independent stage_cap validates before mutation, stages
a clear as a retained key with absent payload and distinguishes a previous
clear from a new key. At ELF VAs 0x2c4efa0, 0x55bbaf0 and 0x55bc580,
+0x2bd checks presence and +0x390 clears EDX on absence. +0x3a0 calls
0x2dbefa0 or 0x4dd3d10 with result at RSP+240, asset, tag, payload.
Both insert FDEs use +0x38 for the tree length test before lookup.
Ring search at +0x189 returns a miss flag ANDed with length >=64.
A hit at 64 stays in the ring. Tree length 31 converts even on a hit.
Tree values start at node+0 with stride 16, keys at +184, length at
+274, children at +280. Wrapped ring rows have stride 24.

Runtime logs: [offline.txt](offline.txt) contains raw instructions,
FDE bounds and hashes, then caller, tree flag, count, key, cap, route,
model and Rust SHA-256 of the ordered result including previous value.
Only Rust runs natively. The static x86_115 model uses synthetic memory.

## Implementation and comparison

Two isolated release archives matched. All 180 cases agreed including
60 low-cap rejections and 72 occupied updates through return. The other
48 stop at the first structural call (30 demotions, six promotions,
six each ring/tree inserts). For those the remaining ordered contents
use the inferred map contract. Threshold mutations 32 to 33 and 64 to
65 change route and representation. The initial incorrect +8 value
offset returned a previous clear for key 2 and left its payload unchanged.
Replay retains this failure as a control.

## Results and limitations

No structural helper internals, allocation, unwind or full caller proof.
No masks, new window or gate. Next trace vacant wrapped ring insertion
through the row moves, including index selection and return niche.
