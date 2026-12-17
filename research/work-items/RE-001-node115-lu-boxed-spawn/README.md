# RE-001 · Node #115 `base/src/lu.rs:215:36` boxed spawn instances

Component: foundation ([#3906](https://github.com/lalalune/hyperliquid-source/issues/3906)),
tracked under the acceptance audit [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).
Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The target was never executed.

## Question

19 unregistered FDE bodies cite the Location `base/src/lu.rs:215:36`
(`0x6401480` → RELATIVE `0x4326c1`, line 215, column 36). Five of them have
the same 224-byte shape. Can an independently authored Rust 1.95.0 source
rebuild those five bodies?

## Observations (static)

| FDE | Bytes | `malloc` size | Caller |
| --- | ---: | ---: | --- |
| `0x15d6230..0x15d6310` | 224 | `0xa0` | `0x1534f75` |
| `0x2a90f00..0x2a90fe0` | 224 | `0xb0` | `0x2cb92d4` |
| `0x2a90fe0..0x2a910c0` | 224 | `0x9a0` | `0x2cbdd32` |
| `0x2a910c0..0x2a911a0` | 224 | `0x1ad0` | `0x2cbe5b4` |
| `0x2a911a0..0x2a91280` | 224 | `0x280` | `0x2cb9751` |

Each body takes `(rdi, rsi, rdx = &value)`, allocates the value size with
alignment 8 through the GOT slot `0x64df480`, copies it with `memcpy`
(`0x64df508`), tests the 32-bit word at `0x64f03d8` against zero, calls
`0x64df9f0` with a one-byte `Some` closure and the Location above when it is
nonzero, and finally calls `0x15d6730(rdi, rsi, 1, box, vtable)`. Two landing
pads drop the box through `0x15dacd0(box, vtable)` or the unboxed value, each
guarded by a `panic_in_cleanup` pad (`0x64df4c0`), then `_Unwind_Resume`.

## Reconstruction and result

[`probe/src/main.rs`](probe/src/main.rs) is independently authored MIT source:
a generic `spawn<F: Future<Output = ()> + Send + 'static>(name: &str, fut: F)`
that does `Box::pin(fut)` into `Pin<Box<dyn Future<Output = ()> + Send>>`,
`INIT.call_once(..)` on a `std::sync::Once`, then `spawn_inner(name, 1, fut)`.
It is built as a `tikv-jemallocator` 0.6.0 global-allocator binary with
`lto = "thin"`, `overflow-checks = true`, 16 codegen units and
`-C save-temps`; the post-ThinLTO object keeps its real relocations.

| Measure | Value |
| --- | ---: |
| Complete FDE windows | 5 |
| Bytes | 1,120 |
| Non-relocation bytes equal | 800 / 800 |
| Relocation-field bytes (16 fields × 4 × 5) | 320 |
| Windows relocation-qualified | 5 / 5 |

[`verify.py`](verify.py) resolves every target relocation field. Each probe
reference used by all five bodies resolves to one target address: the `Once`
word `0x64f03d8`, the Location `0x6401480`, the worker `0x15d6730`, the
`Pin<Box<dyn Future + Send>>` drop `0x15dacd0`, and GOT slots for
`_rjem_malloc`, `memcpy`, `Once::call`, `handle_alloc_error` and
`panic_in_cleanup`, plus `_Unwind_Resume@plt`. Controls: swapping bodies
between instances (different allocation immediates) and flipping one
non-relocation byte per body are all rejected (10/10).

Two earlier probe variants did not match and are kept here as negative results:
a non-LTO object (allocator shim and GOT-indirect locals), and a probe whose
future `Drop` was provably nounwind, which omitted the second
`panic_in_cleanup` pad that the target has at body offset `0xda`.

## Inferences

- `0x15d6730` is the shared named-worker launcher already described in
  `RE-001-node115-disable-worker-launch-admission`; these are the
  `Box<dyn Future>` adapters in front of it, specialised per future type.
- The third worker argument is the constant 1 in every instance. Its type
  (integer, bool or enum) is not determined by these bytes.
- The global allocator is jemalloc (`_rjem_malloc`), consistent with earlier
  foundation packets.

## Unknowns and exclusions

- The other 14 `lu.rs:215:36` bodies (other shapes and sizes, e.g. `0x15d6310`,
  `0x4780990`, `0x47833c0`) are not covered.
- The future types, their vtables, `0x15d6730`, `0x15dacd0`, the `Once`
  closure body and the init hook are outside these windows.
- Byte equality of these adapters does not establish component behavior or
  the foundation `identity` gate. No gate change.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-lu-boxed-spawn/rebuild.py work/lu-boxed-spawn   # rebuild, check committed outputs
python3 research/work-items/RE-001-node115-lu-boxed-spawn/verify.py                        # offline, no build
```
