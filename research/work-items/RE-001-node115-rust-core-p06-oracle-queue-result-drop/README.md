# RE-001 · rust-core part 6: drop of the oracle snapshot queue JSON result (0x3f309f0)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
addresses are ELF virtual addresses, ends exclusive. Issue 11390.

## Result

One complete node 115 FDE, [0x3f309f0, 0x3f30b93), 419 bytes, is relocation-qualified against the rustc 1.95.0 post-ThinLTO
function `core::ptr::drop_in_place::<Result<VecDeque<(Time, OracleSnapshot)>, serde_json::Error>>` built by `build.sh`:
393 bytes raw-equal, every byte outside its 7 relocation fields equal, and every operand reaches a consistent node 115
target (`census.py`, `offline.log`). Registered in `research/byte-windows/rust-core-p06-oracle-queue-result-drop.json`
as foundation / rust-core (compiler drop glue).

## Observations (from node 115)

* The only callers are two sites (0x3fcb7ae, 0x3fcb7c3) of 0x3fcae20, the serde_json `deserialize_seq` for
  `VecDeque<(Time, OracleSnapshot)>` registered by RE-002-node115-vendored-p16-p05-patched-readers.
* Err arm (niche i64::MIN in the VecDeque capacity at +0): frees the boxed 0x28-byte `serde_json` ErrorImpl after its
  code: tag 0 frees a `Box<str>`, tag 1 calls the out-of-line `drop_in_place::<io::Error>` 0x3f38b20.
* Ok arm: walks both halves of the ring buffer of 40-byte rows, frees each row Vec (capacity at row +0x10, pointer
  at +0x18, element size 96 bytes, no element drop glue), then frees the buffer (capacity times 40).

## Source and limits

* The types are layout stand-ins: `Time { date: i32, secs: u32, frac: u32 }` (as in src/node115-risk-user-time-touch),
  `OracleSnapshot { pxs2: Vec<OracleKindMap<OraclePx>> }` as in the pair-contexts harness, with `OraclePx` padded to
  32 bytes (`u: Time, p: u64, q: u64`) so the element is 96 bytes. The node field types beyond size and the absence
  of drop glue are not established, and the label says so.
* `harness/src/main.rs` builds the value without a serde_json parse (`parse_q` is unused): with a parse in the crate
  the `ErrorCode` drop stays out of line. The two never-inlined `io::Error` users and the `BTreeMap<u64, u64>` collect
  are company functions; without them the body differs. These are build devices, not claims about the node. The scratch
  probes behind these two statements are not committed, so they are not evidence here.

## Reproduce

    research/work-items/RE-001-node115-rust-core-p06-oracle-queue-result-drop/build.sh $TMPDIR/otb
    python3 research/work-items/RE-001-node115-rust-core-p06-oracle-queue-result-drop/census.py --verify --rebuild $TMPDIR/otb/release/deps
