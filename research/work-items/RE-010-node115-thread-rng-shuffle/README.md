# RE-010: node #115 Vec shuffle helper with rand::thread_rng

Issue #3914 (found on the l1-shared part list; attributed by callers to `node-runtime` and `consensus`).
Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The binary is only read, never executed.

**Question:** what are the functions at `0x4e36fb0` (217 B) and `0x4e37090` (221 B)?

**Result:** two instances of one generic helper that shuffles a `Vec` in place with `rand::thread_rng()` (rand 0.8.5)
and returns it. With rustc 1.95.0 both match #115 instruction for instruction, as does the rand shuffle instance the
20-byte helper calls (`0x57e91c0`, 398 B). Three new windows, 836 bytes; all bytes outside relocation fields are equal.

| Window | Bytes | Equal outside relocations | Component |
| --- | ---: | ---: | --- |
| `0x4e36fb0` helper, 16-byte elements | 217 | 173 of 173 | node-runtime |
| `0x4e37090` helper, 20-byte elements | 221 | 177 of 177 | consensus |
| `0x57e91c0` `<[T] as SliceRandom>::shuffle`, 20-byte elements | 398 | 366 of 366 | rand 0.8.5 (vendored-crates) |

#H Source

```rust
pub fn shuffled<T>(mut v: Vec<T>) -> Vec<T> {
    v.shuffle(&mut rand::thread_rng());
    v
}
```

The harness instantiates it for `(u64, u64)` (a layout stand-in for the 16-byte element) and `[u8; 20]`, from callers in
separate modules. Profile: opt-level 3, overflow checks, thin LTO, **codegen-units = 8**, jemalloc.

#H Observations (target)

- Callers: `0x4e36fb0` from `0x5a63100` (`node/src/connections.rs`) and `0x5a6e1e0` (`node/src/abci_latency_sampler.rs`);
  `0x4e37090` from `0x5a79730` (`node/src/consensus/rpc.rs`). Owners come from the RE-001 owner table.
- Each helper inlines the `THREAD_RNG_KEY` access: a local-exec TLS read (value at TP-0x4a8, state byte at TP-0x4a0),
  the lazy-init call `get_or_init_slow`, the `Rc` increment and `Rc::drop_slow` through the GOT.
  The TLS fields are relocation fields; verify.py checks that every TLS field of both helpers names the same slot.
- The 16-byte helper calls `0x5a8a610` (619 B), the rand shuffle for its element type. This harness does not reproduce
  that body; it is not registered here.
- Panic Locations match exactly in line and column: `library/std/src/thread/local.rs:479:25` and
  `rand-0.8.5/src/seq/mod.rs:590:18` (the node path is `/home/ubuntu/hl/code_Mainnet/z_vendor/rand-0.8.5/...`).
- The std `panic_access_error` callee (`0x5c9d1c0`) is registered under the label "held lock access panic"; verify.py
  checks it by comparing the linked harness function instruction for instruction instead of by label.

#H Build observations (offline.log)

- codegen-units = 8 gives all three sizes. at 4 units the 20-byte helper is 3 bytes shorter (0xda); 16 units keep the TLS accessor out of line; 1 and 2 units inline the rand shuffle.
  The value is a build device for this harness, not a claim about the node.

#H Unknowns

- The 16-byte element type, the module that defines the helper, and its real name.
- The TLS slot is checked for consistency only; its identity as rand `THREAD_RNG_KEY` rests on the code shape.

#H Reproduce

```bash
python3 research/work-items/RE-010-node115-thread-rng-shuffle/verify.py
(cd research/work-items/RE-010-node115-thread-rng-shuffle && sha256sum -c MANIFEST.sha256)
```
