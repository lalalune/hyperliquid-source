# RE-008 · tokio 1.53.1: drop glue of ArcInner<Chan<String, unbounded::Semaphore>> (0x2c8dca0)

- **Issue**: #11390 (small dependencies: settles the alloc row 0x2c8dca0 listed under "Remaining work").
  **Target**: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source build**: rustc 1.95.0, `cargo build --release --locked`, ThinLTO, overflow checks, tikv-jemallocator 0.6.0,
  `RUSTFLAGS=-Csave-temps`; [harness/](harness/) uses only tokio 1.53.1 (the release the z_vendor panic locations fit,
  RE-002-node115-data-objects/versions.tsv).
- **Credit**: dependency window (`vendored-crates`, tokio). Component `foundation`. No first-party credit, no gate change.
- **Claim status**: observation for the byte comparison and the control; inference for the semaphore type (below).

## Result

| Start | Bytes | State | Equal non-reloc. B | Raw-equal B | Relocations |
|---|---:|---|---:|---:|---:|
| `0x2c8dca0` | 227 | relocation-qualified match | 211/211 | 212 | 4 |

The relocations decode to `_rjem_sdallocx` (GOT), `tokio::sync::mpsc::list::Rx<T>::pop` (0x2cce7a0, 447 B),
`_Unwind_Resume` and `panic_in_cleanup`; see [offline.log](offline.log). The window replaces the census row
`node115-i3929-hse-2c8dca0` (an unmatched same-extent candidate tagged rust-alloc, built for a harness-defined element
type), which is kept as `prior_candidate`. The extent was already registered, so no new extent is added; the
dependency tag changes from rust-alloc to vendored-crates (tokio drop glue).

## Element and semaphore type (observation, then inference)

- The body pops 24-byte values through `list::Rx::pop`, tests the `Option<Read<T>>` niche 0x8000000000000001 and frees
  0x320-byte blocks (32 slots of 24 B plus the block header). `String` and `Vec<u8>` would compile to the same body.
- The only caller, 0x2cee240 (514 B, a node-runtime constructor), allocates the 0x200-byte, 0x80-aligned `ArcInner`
  and stores 0, 1, 0 at Chan offset +0x1c0..+0x1d0, which is what the harness's `unbounded_channel::<String>()` stores.
  The bounded `Chan<String, bounded::Semaphore>` drop compiles to the same 227 bytes, so this body alone does not
  separate the two; the constructor does.
- Control (`verify.py --controls`): without the unbounded String channel the window is lost (0/1).

## Reproduce

```
python3 -B research/work-items/RE-008-node115-tokio-unbounded-string-chan-drop/verify.py             (committed body vs node 115)
python3 -B research/work-items/RE-008-node115-tokio-unbounded-string-chan-drop/verify.py --build     (rebuild, same body)
python3 -B research/work-items/RE-008-node115-tokio-unbounded-string-chan-drop/verify.py --controls
python3 tools/run_tests.py --only tests/test_node115_tokio_unbounded_string_chan_drop_115.py
```

The captured ELF is only read, never executed. bodies.bin holds the harness body with every relocation field zeroed.
