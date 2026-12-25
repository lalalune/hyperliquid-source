# RE-010: the `handle_request_rate_limiter` lazy-cell initializer at 0x2f19520

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

[RE-008](../RE-008-request-rate-limiter-observer-115/README.md) mapped what `0x2f19520` (267 B, complete
`.eh_frame` FDE) writes. Can that body be compiled from Rust, and what source shape gives its copy chain?

## Result

Yes. The rebuild gives 267 bytes, 251 raw-equal, and no difference outside the 4 relocation fields. Every masked
operand resolves to the same thing on both sides: the 27-byte name `handle_request_rate_limiter` at `0x644408`,
the `0.001` constant at `0x459af0`, GOT slot `0x64e1020` (→ the observer constructor `0x1548bb0`) and the
`memcpy` GOT slot `0x64df508`. Numbers, operands and two clean offline rebuilds are in [offline.log](offline.log).

## Observations from the node

- The constructor writes a 0x260-byte observer to `rsp`. The initializer then stores `+0x0 = 1`, `+0x8 = 2.0`.
- It copies observer `+0x0..+0x1f8` to a second stack slot (`rsp+0x260`, `0x2f1957e`), moves observer
  `+0x200..+0x260` straight to the output (`rbx+0x208..+0x268`), copies the 0x1f8 bytes back to `rsp+7`
  (`0x2f195ee`), stores byte `rbx+0 = 0` and copies `rsp..rsp+0x1ff` to `rbx+1` (`0x2f19600`).
  Last it stores `rbx+0x200 = 6000` and `rbx+0x268 = 1`. The frame is 0x458 = 0x260 + 0x1f8.
- The second copy lands on the first slot, so the observer temporary is dead before the 0x1ff-byte slice of the
  mutex temporary is live (stack colouring), which is why the copy is not forwarded.

## Inferred layout (names invented)

- Cell value (0x270 B; the `LazyLock` state dword is at `+0x270`, see RE-008): `{ Mutex<Observer>, AtomicU64 }`.
  `+0x0` is the parking_lot lock byte, the observer is at `+0x8`, the stride at `+0x268`. RE-008 shows the record
  wrapper `0x15494d0` reads `+0x268` before it takes the lock, so the stride is modelled outside the mutex.
- Observer `+0x1f8` is the ring/vector capacity (default 2000; 6000 here). This follows the repr(C) observer
  layout of `RE-012-node115-rpc-frame-read-poll-partial/net-utils/src/ip_semaphore/observer.rs`
  (`secondary` +0x0, `last_window` +0x10, `window` totals +0x78, two 0xb0-byte optional streams, `capacity`
  +0x1f8, `scaled` +0x25c), checked by the `const` asserts in `harness/base/src/lib.rs`.
- `+0x0/+0x8` is `secondary = Some(2.0)`.

## What made it match

Qualitative scratch builds (rustc 1.95.0, thin LTO, cgu 16); they are not part of the replay.

- Setting `capacity` on the observer before `Mutex::new` gives 163 B (the copy goes straight to the output).
  Setting it through `Mutex::get_mut` gives the 0x1ff-byte mutex slice but only 249 B: MIR GVN/copy-prop merges
  the observer temporary into the mutex construction and memcpyopt forwards the head copy.
- The extra 0x1f8-byte hop appears when the observer temporary is borrowed by a `&mut self` setter that rustc does
  not inline at MIR level but thin LTO does inline. A leaf setter is offered for cross-crate MIR inlining and gives
  249 B again. With the nightly-only `-Zcross-crate-inline-threshold=never` the leaf setter gives the exact body,
  which confirmed the mechanism. The stable harness makes the setter non-leaf with an `assert!` that folds on the
  constant argument.
- Field types matter: with a model made of plain `u64` arrays the same spellings give different copy splits.

## Modelling assumptions

- The setter body (`assert!(secondary > 0.0)`) is a stand-in. The binary only shows that the setter was not
  MIR-inlined but was LTO-inlined. The real check (if any) is unknown.
- The observer field types other than the offsets above are stand-ins (`Liner`, `Stamp`, `Totals`); the
  constructor body is not compared (`0x1548bb0` is called through the GOT and is outside this window).
- The record path `record_request` in the harness exists only to keep the cell alive. It is not compared.

## Replay

    python3 research/work-items/RE-010-node115-request-rate-limiter-cell/census.py --verify --rebuild
    python3 -m unittest -v tests.test_re010_request_rate_limiter_cell_115
