# RE-012: start of the "node slow abci_state driver" thread

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probe is run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate twice with rustc 1.95.0 (ThinLTO, overflow checks, 4 codegen units, empty `CARGO_HOME`). Two
complete .eh_frame FDEs, 1,275 bytes, equal the compiled bodies outside relocation fields: 1,139 bytes raw-equal, 0
non-relocation differences. With the #115 destinations filled in, each body is the #115 FDE exactly.

| FDE | bytes | raw-equal | function | dependency |
| --- | ---: | ---: | --- | --- |
| `0x5a6cbc0` | 999 | 904 | makes the channel, boxes the closure, starts the thread, returns the sender | none (first-party) |
| `0x5a579d0` | 276 | 235 | drop of that closure | rust-core |

`0x5a6cbc0` is built from the vendored tokio 1.53.1 source and std Arcs. `0x5a579d0` is a layout model in `src/main.rs`.

## Observations (#115)

- `0x5a6cbc0(out, a, b, &request, c)` calls 0x5649df0 on the contents of `a` and keeps the returned byte.
- It then makes an unbounded tokio channel (0xb20-byte first block, 0x200-byte shared part) and a shared counter that starts at 0.
- The returned 40 bytes are channel, counter, `slow abci block`, 5000. The receiver has the same name but no 5000.
- The boxed closure has 0xb8 bytes: request 0, `a` 0x78, channel 0x80, counter 0x88, name 0x90, `c` 0xa0, `b` 0xa8, flag 0xb0.
- Its vtable 0x64b8a00 names 0x5a579d0 as drop and 0x5a34440 as call. 0x15d63c0 starts it as `node slow abci_state driver`.
- The closure drops `a`, request, receiver, `c`, `b`; the constructor's unwind path drops `c`, request, `b`, `a`.

This agrees with [the sender packet](../RE-008-slow-abci-block-sender-115/), which called the channel unbounded from its send path.

## Inference and unknowns

- 88-byte messages follow from the block size. The Vec of 40-byte elements in it comes from the sender packet and is not compared here.
- What the states, the request and the flag mean is not known. The 5000 is only stored; no use of it is shown.
- `0x5a6cbc0` needs the handles' `drop_slow` in the same library crate and tokio's `list::channel` in another codegen unit. The
  padding modules in `up/src/lib.rs` arrange the second; they are not a claim about the original source.
- The driver body 0x5a34440 is not modelled. The control, a 96-byte message, is rejected.

## Reproduce

    python3 -B research/work-items/RE-012-node115-slow-abci-driver-start/verify.py
    python3 -B research/work-items/RE-012-node115-slow-abci-driver-start/verify.py --self-test

Tests: `tests/test_slow_abci_driver_start_115.py`. The crate is MIT; tokio and its dependencies keep their own terms.
