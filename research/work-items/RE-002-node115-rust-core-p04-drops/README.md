# RE-002: drop glue on the rust-core-p04 list, rebuilt from layout-equivalent Rust types

- Component: `foundation` (allocation only), dependency `rust-core` (issue #11390)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: 1 complete compiler function equal outside its relocation fields; its one callee is not reproduced.
  Not linked. Addresses are ELF VAs. The captured binary is read, never executed.

## Result

| Window | Bytes | Raw-equal bytes | References |
|---|---:|---:|---|
| 0x2c9d810 | 77 | 71 | the tail call to 0x2ca6e30 (drop of the boxed 0x42c8-byte state) is not reproduced |

`--verify` rejects a corrupted copy of the body.

## Observations

- 0x2c9d810 takes its argument in two registers (rdi = first word, rsi = second word) instead of a pointer.
  It derives a variant index from the first word (values with the sign bit set give index first-word XOR 2^63,
  every other value is the data-carrying variant 2). Indices 0 and 1 tail-call 0x2ca6e30 with the second word,
  index 2 frees first-word * 4 bytes at the second word (a `Vec<u32>` with capacity in the first word), and any
  higher index returns.
- Its only direct callers are unwind paths: one in 0x2ca5a00 and one in 0x2cc1120 (both call sites load the two
  words from the caller record and `call 0x2c9d810`).
- 0x2ca6e30 frees a 0x42c8-byte block in its cleanup path, so the two boxed variants hold one large boxed record.

## Method

- `harness/src/bin/small.rs` declares `enum E { A(Box<Big>), B(Box<Big>), C(Vec<u32>), D }` and two
  never-inlined functions that move the value out of a `&mut` record across a call that may unwind, so only the
  unwind path drops it. LLVM then keeps `drop_in_place::<E>` out of line and promotes its pointer argument to the two
  words it reads, as in #115. `Big` is a stand-in; its drop is the unresolved callee.
- `packet.py` (from RE-002-node115-rust-core-p02-state-drops, renamed outputs) builds the harness with rustc 1.95.0
  (release, overflow checks, ThinLTO, jemalloc; 16, 1, 4 and 64 codegen units), compares every core/alloc function of
  the post-ThinLTO objects with every complete `.text` FDE that no other registered window covers, resolves every
  relocation against node memory and accepts an unresolved callee only for addresses in `allocation.txt` (the
  rust-core-p04 part list).

## Inference and limits

- Type names are stand-ins; the source enum and the boxed record are not identified. The callers are async-state
  cleanup code (owner table: unknown, callers in node-runtime and an unowned function).
- Compiler-generated drop glue tagged `rust-core`; no first-party credit and no gate change. Unwind is not compared here.

## Reproduce

```sh
P=research/work-items/RE-002-node115-rust-core-p04-drops
python3 $P/packet.py --build --match --verify
python3 $P/packet.py --list
python3 tools/run_tests.py --only tests/test_rust_core_p04_drops_115.py
```

`--build` needs rustc 1.95.0 and writes to `work/p04-drops-target` unless `P04_TARGET` is set.

## Evidence

Change types: non-ui

Test results: `offline.log` has the toolchain, the target digest, the four builds, the match summary, the corruption
control and the window line with its unresolved callee.
