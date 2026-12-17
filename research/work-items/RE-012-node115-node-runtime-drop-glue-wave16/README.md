# RE-012 node 115 node-runtime drop glue, wave 16

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 14 compiled bodies equal 18 complete node 115 FDEs, 4,158 bytes, outside their four-byte relocation fields.
3,682 bytes are outside those fields and none differ. In every function the external destinations pair one-to-one with
those of the model, and the LSDA call-site tables are equal or absent on both sides.

| address | bytes | role | model type | codegen units | component, dependency |
|---|---|---|---|---|---|
| 0x4df9790 | 343 | owned map value with two small-or-large maps | VoteValue | 16 | foundation, rust-core |
| 0x5a50880 | 342 | message with a row vector and a result of groups | NodeMessage | 4 | node-runtime, rust-core |
| 0x4f34630, 0x5620c90, 0x5a50e80 | 332 | rayon job result holding a vector | rayon_core::job::JobResult\<Vec\<JobItem>> | 16 | node-runtime, vendored-crates |
| 0x5a4c1e0 | 274 | stream peer state | StreamPeer | 16 | node-runtime, rust-core |
| 0x5629950 | 264 | job result holding a unit result | JobResult\<Result\<(), StreamError>> | 16 | node-runtime, vendored-crates |
| 0x5a51a80 | 260 | pair of semaphore permits | (tokio OwnedSemaphorePermit, OwnedSemaphorePermit) | 16 | node-runtime, vendored-crates |
| 0x5a3fac0 | 253 | bounded channel state | tokio::sync::mpsc::chan::Chan\<Msg, bounded::Semaphore> | 2 | node-runtime, vendored-crates |
| 0x51af0f0, 0x56210f0, 0x5a3a7f0 | 214 | optional log line with nested line vectors | Option\<LogB\<Tri\<Vec\<Line168\<Tri\<String>>>>>> | 4 | node-runtime, rust-core |
| 0x5621630 | 188 | optional log line with a line vector | Option\<LogA\<Tri\<Vec\<Line88>>>> | 16 | node-runtime, rust-core |
| 0x4f32170 | 181 | two numbers and a bounded sender | (u64, u64, tokio bounded Sender\<Msg>) | 16 | node-runtime, vendored-crates |
| 0x5a43610 | 164 | result of split block pairs | Result\<Vec\<SplitBlock>, StreamError> | 16 | node-runtime, rust-core |
| 0x5638730 | 123 | large state holding two shared handles | TwoHandles | 16 | exchange, rust-core |
| 0x5a5a240 | 95 | result of groups | Result\<Vec\<Group>, (u8, [u64; 3])> | 4 | node-runtime, rust-core |
| 0x5a43180 | 33 | optional channel item with a shared handle | Option\<Option\<(Arc\<_>, Instant)>> | 16 | node-runtime, rust-core |

All windows carry a dependency tag, because the code is core::ptr::drop_in_place glue that the compiler generates,
or glue of rayon and tokio types. They are compared bytes, not first-party credit.
17 windows, 3,970 bytes, are registered from here. 0x5621630 was registered by another packet first and is only compared.

## Method

The model directory is a small Rust crate with a lock file. Its types were inferred from the node 115 disassembly, then
compiled with Rust 1.95.0, release, thin LTO and overflow checks. No byte of the bodies comes from the target: verify.py
copies each compiled body into bodies.bin with its relocation fields set to zero, and compares the rest with node 115.

The codegen-unit count decides what LLVM inlines into a drop function, so one count does not reproduce all the bodies.
functions.json names the count used for each. offline.log ends with a survey of 1, 2, 3, 4, 5, 6, 8 and 16 units that
lists every body that differs at each count.

## What this does not show

- Type and field names are descriptive. The binary has no names for these types. Plain fields are padding of the right size.
- Nested types with their own out-of-line drop (RollingWriter, CountedSender, JobItem and others) are opaque stand-ins.
  Their node 115 drop functions are paired by position only and are not reconstructed here.
- StreamError reproduces the variant tags and owned strings that the drop code tests, not the meaning of the variants.
- For 0x5629950 the model uses a local enum with the shape of rayon_core::job::JobResult. The other rayon body uses the
  real rayon-core 1.12.1 type.


## Ownership

- 0x4df9790: called from 0x4d59960, registered to foundation as the iterator step of a map with a vote action key.
- 0x5a50880: callers 0x5a6e1e0 and 0x5a8b130 carry node/src/node.rs panic locations.
- 0x4f34630, 0x5620c90, 0x5a50e80: dropped by rayon-core job code (rayon-core/src/job.rs locations in 0x59e9610).
- 0x5a4c1e0: caller 0x5a82670 carries node/src/gossip_config.rs and is reached from the stream task 0x5a81ed0.
- 0x5629950: three-state job result layout of rayon_core::job::JobResult; the model uses a local enum of the same shape.
- 0x5a51a80: callers 0x5a60a50 (gossip_rpc.rs) and 0x5a77350 (consensus/server.rs).
- 0x5a3fac0: reached from 0x5a7c7d0 and the Arc drop_slow 0x5a8ee80.
- 0x51af0f0, 0x56210f0, 0x5a3a7f0: callers carry node/src/aux.rs and node/src/node.rs locations.
- 0x5621630: dropped by 0x563e6b0, called from 0x5a6bfb0 (node/src/node.rs).
- 0x4f32170: called from the registered profiled write closure 0x4fca1c0.
- 0x5a43610: caller 0x5a81650 carries node/src/nv_stream.rs.
- 0x5638730: called only from 0x5601e50 and 0x5605ee0, whose locations are l1/src/exchange/end_block.rs.
- 0x5a5a240: caller 0x5a6e1e0 carries node/src/node.rs.
- 0x5a43180: used by tokio channel code reached from 0x5a7f6f0 (node/src/consensus/network.rs).

## Reproduce

    python3 -B verify.py --check                      (committed bodies against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit counts)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
