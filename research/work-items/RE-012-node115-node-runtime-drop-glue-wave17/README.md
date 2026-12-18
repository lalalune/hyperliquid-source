# RE-012 node 115 node-runtime drop glue, wave 17

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 3 compiled bodies equal 7 complete node 115 FDEs, 2,443 bytes, outside their four-byte relocation fields.
2,291 bytes are outside those fields and none differ. In every function the external destinations pair one-to-one with
those of the model, and the LSDA call-site tables are equal or absent on both sides.

| address | bytes | role | model type | codegen units | component, dependency |
|---|---|---|---|---|---|
| 0x4f32350, 0x562f990, 0x5a4a420 | 528 | rayon job result holding two collect results | rayon_core::job::JobResult\<(CollectResult\<Elem136>, CollectResult\<Elem136>)> | 2 | node-runtime, vendored-crates |
| 0x5a404e0 | 328 | map with an inline vector form and a tree form, after a hash list | HashIndex | 4 | node-runtime, rust-core |
| 0x5630350, 0x5630510, 0x5634b30 | 177 | rayon job result holding two vector lists | rayon_core::job::JobResult\<(LinkedList\<Vec\<Elem48>>, LinkedList\<Vec\<Elem48>>)> | 4 | node-runtime, vendored-crates |

All windows carry a dependency tag: two of the shapes are drop glue of rayon-core job results and one is
core::ptr::drop_in_place glue. They are compared bytes, not first-party credit.

## Method

The model directory is a small Rust crate with a lock file. Its types were inferred from the node 115 disassembly, then
compiled with Rust 1.95.0, release, thin LTO and overflow checks. No byte of the bodies comes from the target: verify.py
copies each compiled body into bodies.bin with its relocation fields set to zero, and compares the rest with node 115.

The two rayon shapes come from real rayon 1.10.0 parallel collects in the model: an indexed map and collect gives the
job result with two CollectResult values, and an unindexed filter_map and collect gives the job result with two linked
lists of vectors. The codegen-unit count decides inlining, so functions.json names the count used for each shape.
offline.log ends with a survey of 1, 2, 3, 4, 5, 6, 8 and 16 units that lists every body that differs at each count.

## What this does not show

- Type and field names are descriptive. Plain fields are padding of the right size.
- Elem136 and Row144 only reproduce what the drop code touches: a vector of 144-byte rows at +0x18, each row with a
  byte buffer at +0x20. The same element layout is the row of a small-or-large map in 0x51b2c50, 0x56252b0 and
  0x5a3fe20, which this model does not reproduce yet.
- The code that starts the rayon jobs is not traced. Their component follows the part list.


## Ownership

- 0x4f32350, 0x562f990, 0x5a4a420: callers 0x4f08c10, 0x4f0c700 and 0x4f0cab0 are rayon-core StackJob bodies (job.rs:230); the code that starts the job is not traced, so the component follows the part list.
- 0x5a404e0: callers include 0x5a82670, whose locations name node/src/gossip_rpc.rs, and 0x5a5c610.
- 0x5630350, 0x5630510, 0x5634b30: callers 0x5660df0, 0x5666770 and 0x5668210 are rayon-core StackJob bodies (job.rs:119); the code that starts the job is not traced, so the component follows the part list.

## Reproduce

    python3 -B verify.py --check                      (committed bodies against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit counts)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
