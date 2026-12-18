# RE-012 node 115 node-runtime drop glue, wave 18

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 3 compiled bodies equal 5 complete node 115 FDEs, 1,482 bytes, outside their four-byte relocation fields.
1,318 bytes are outside those fields and none differ. In every function the external destinations pair one-to-one with
those of the model, and the LSDA call-site tables are equal or absent on both sides.

| address | bytes | role | model type | codegen units | component, dependency |
|---|---|---|---|---|---|
| 0x51b2c50, 0x56252b0, 0x5a3fe20 | 306 | optional log record with a writer and a small-or-large map of grouped rows | Option\<Rec306x> | 16 | node-runtime, rust-core |
| 0x5a43040 | 307 | client block cache with a small-or-large map | ClientCache | 16 | node-runtime, rust-core |
| 0x5a439c0 | 257 | unbounded channel state of numbered shared items | tokio::sync::mpsc::chan::Chan\<Numb\<Arc\<_>>, unbounded::Semaphore> | 1 | node-runtime, vendored-crates |

All windows carry a dependency tag, because the code is core::ptr::drop_in_place glue that the compiler generates,
or glue of a tokio type. They are compared bytes, not first-party credit.

## Method

The model directory is a small Rust crate with a lock file. Its types were inferred from the node 115 disassembly, then
compiled with Rust 1.95.0, release, thin LTO and overflow checks. No byte of the bodies comes from the target: verify.py
copies each compiled body into bodies.bin with its relocation fields set to zero, and compares the rest with node 115.
offline.log ends with a survey of 1, 2, 3, 4, 5, 6, 8 and 16 units that lists every body that differs at each count.

Two layout points decide the bodies:

- In the 306-byte record the memory order is string, writer, map, but the drop order is string, map, writer. Rust keeps
  declaration order for drops and sorts fields of equal alignment by niche size, largest first. The writer therefore
  needs a string-sized niche, larger than the niche of the map, so the model writer starts with a ManuallyDrop String.
- Both map drops call the deque drop and the tree iterator drop out of line, as node 115 does, only when the model has
  other users of the same map types. Modules e0 and e1 and the IntoIter entries of the model provide them.

## What this does not show

- Type and field names are descriptive. Plain fields are padding of the right size.
- WriterX and the shared payloads ShA and ShB are opaque stand-ins. Their node 115 drop functions are paired by position only.
- The channel item Numb only reproduces what the drop code touches: a non-zero 32-bit tag and an Arc at +16.


## Ownership

- 0x51b2c50, 0x56252b0, 0x5a3fe20: only caller 0x51cf360, whose location is node/src/aux.rs:262.
- 0x5a43040: only caller 0x5a62220, the child peers status task of node/src/gossip_rpc.rs (its own location is base/src/lu.rs:215); the map callees 0x57d76b0 and 0x5250480 are the client block cache drops of RE-012-node115-client-cache-map.
- 0x5a439c0: callers 0x5a7c7d0 (base/src/lu.rs:215) and the Arc drop_slow 0x5a8ee10; the channel owner is not traced, so the component follows the part list.

## Reproduce

    python3 -B verify.py --check                      (committed bodies against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit counts)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
