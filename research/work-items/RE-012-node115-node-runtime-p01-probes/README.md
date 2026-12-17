# RE-012 node #115: node-runtime-p01 probes

Issue #3927 (node-runtime-p01 part list). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One harness (`harness/`, rustc 1.95.0, jemalloc global allocator, thin LTO, `codegen-units = 256`, one module per probe)
for small functions of the node-runtime-p01 part list that are solved one at a time. `verify.py` builds it, compares every
`SPEC` row with complete `.eh_frame` FDEs of #115 and writes `records.json`, `bodies.bin` and `placed.bin`.
Relocation fields of `placed.bin` hold destinations decoded from #115 operands (not linked); every other byte is compiled.
`offline.log` holds the double build and the self-test.

| Key | Starts | Bytes each | Owner | Compiled function |
| --- | --- | ---: | --- | --- |
| `g94` | `0x2c8eb50`, `0x562a3a0` | 94 | foundation / rust-core | `drop_in_place::<core::array::Guard<Vec<[u64; 2]>>>` |

## g94: array clone unwind guard
- Observation: `0x2c8eb50` is called once, from the landing pad of `0x2ceb900`, which clones three `Vec`s of 16-byte
  elements one after the other (allocation, 16-byte copy loop) and passes the number of finished clones (0, 1 or 2)
  as the guard length; `0x562a3a0` is called once, from `0x5644710`. Both bodies are equal apart from the one GOT call
  field (`__rust_dealloc`, resolved to `sdallocx`).
- Compiled: `#[derive(Clone)] struct S { a: [Vec<[u64; 2]>; 3], b: u8 }`; `<[T; 3] as Clone>::clone` keeps a
  `core::array::Guard` whose glue is emitted out of line. Its body equals both FDEs outside the relocation field.
- Without the jemalloc global allocator the glue inlines the slice drop and calls `free` (no match).
- Unknown: the real element type (any 16-byte, 8-aligned type without drop glue gives this code) and the owner of the
  callers (`0x2ceb900` is on the assets part lists, `0x5644710` on vendored-crates). The glue is core code, so it is
  registered as `foundation` / `rust-core`. The clone `0x2ceb900` itself is not matched here (compiled 466 bytes vs 470).
