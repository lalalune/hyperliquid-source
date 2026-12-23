# RE-002: serde VecVisitor<&RawValue>::visit_seq over serde_json StrRead (node 115)

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Toolchain: rustc 1.95.0, opt-level 3, overflow-checks, ThinLTO, serde 1.0.229, serde_json 1.0.154 (raw_value,
  unbounded_depth), tikv-jemallocator 0.6.0 over the RE-012 jemalloc stub, all vendored, built offline and locked.
- Result: **1 window, 0x267cf50..0x267d08e (318 B), matches outside 6 relocation fields** (294 B raw-equal),
  unregistered before this packet. Numbers: offline.log (a clean build that reproduces the stored result, and a replay).
- Owner: upstream code (serde_core Vec Deserialize, serde_json SeqAccess), registered as component foundation with
  dependency vendored-crates, like its caller deserialize_seq 0x1e2e1e0 and callee has_next_element 0x1dbe700.

## Observations (from the target)

- The function grows a Vec of 16-byte elements (ptr, len pairs: &RawValue) and calls has_next_element 0x1dbe700 and
  serde_json deserialize_raw_value 0x1d77a00 (both already registered) out of line, then frees with sdallocx.
- RawVec grow_one is called through the GOT slot 0x64e6108, whose RELATIVE relocation points to 0x5962620 (registered,
  alloc region). The two sdallocx calls go through slot 0x64df4a0 -> 0x635de30. rebuild.py checks all three slots.
- The earlier allocation label for this extent (a neighbour's name) was wrong.

## Source (harness/)

harness/src/main.rs parses serde_json::from_str::<Vec<&RawValue>>, a request struct {method, params: Option<&RawValue>,
id: &RawValue} and a single &RawValue (the jsonrpsee batch/request pattern); the struct names are ours.
harness/house is a second crate whose only function pushes onto Vec<&RawValue>. That makes the RawVec grow_one
instance external to the reader crate, so the reader calls it through the GOT, as in the target (the same method as
RE-001-clearinghouse-vec-38b1700). In earlier probes without the second crate grow_one was a local direct call
(not committed as evidence here).

## Inference and limits

- Relocation fields are masked in the comparison: 2 direct calls that land on complete FDE starts (one callee length
  equals the compiled callee, one differs; see callee_extent_* in offline.log), 3 GOT loads/calls (targets checked
  against .rela.dyn) and one call to _Unwind_Resume. No literal operands.
- The crate graph of the real node (jsonrpsee) is not reproduced; only this body is.

## Reproduce

    python3 research/work-items/RE-002-node115-p11-rawvalue-seq/rebuild.py                        (replay, no build)
    python3 research/work-items/RE-002-node115-p11-rawvalue-seq/rebuild.py --build NEW_EMPTY_DIR  (compile and compare)
    python3 tools/run_tests.py --only tests/test_p11_rawvalue_seq_115.py
