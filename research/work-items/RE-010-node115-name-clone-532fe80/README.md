RE-010 · Router-2 name clone handler 0x532fe80
==============================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: the complete FDE 0x532fe80..0x532ff88 (264 B), called from the
second timed router at 0x55fb63c, matches a rustc 1.95.0 rebuild of
`main.rs` **relocation-qualified**: 249/264 bytes are raw-equal and every
difference lies in the four declared relocation fields (16 B). One new
window is registered with the unplaced compiler body (`rebuilt.hex`) as
source; nothing from the target is written into it.

Observed behavior (from the bytes):

* If the name length (`a+0x10`) is 101 or more, the handler returns
  `Err` tag 0x158 carrying the pointer to the name (`a+0`).
* Otherwise it clones the name: `_rjem_malloc(len)` through a GOT slot,
  `memcpy` through a GOT slot (GLOB_DAT `memcpy`), and
  `alloc::raw_vec::handle_error` through a GOT slot on a null pointer;
  length 0 uses the dangling pointer 1. The length gate lets LLVM drop the
  isize::MAX capacity check.
* It calls the same-crate function 0x560d4f0 (`ex`, `user`, the owned
  String) and maps its `Result<(), ActionError>` (Ok niche 0x1a2) to
  `Ok(Success::Unit)` (tag 0xe) or copies the 128-byte error (tag 0xf).

| Field | Offset | Kind | Destination (decoded, not compared) |
| --- | --- | --- | --- |
| malloc | 0x41 | GOTPCREL | slot 0x64df480, RELATIVE 0x6355830 |
| memcpy | 0x5c | GOTPCREL | slot 0x64df508, GLOB_DAT memcpy (name checked) |
| set_name | 0x8e | PLT32 | 0x560d4f0 (FDE start) |
| handle_error | 0x104 | GOTPCREL | slot 0x64df498, RELATIVE 0x141e264 |

Source shape (inferences): the clone is `a.name.as_str().to_owned()`
(`String::clone` is an out-of-line std call), the callee result is
matched with `Ok(()) => {}, Err(e) => return Err(e)`; the `?` form is the
negative control and gives 74 non-relocation differences. The allocator
is a minimal inline model of tikv-jemallocator 0.6.0 `GlobalAlloc` (MIT),
so the rebuild needs no registry crate. Names, field types and the callee
body are unknowns.

Replay
------

    python3 research/work-items/RE-010-node115-name-clone-532fe80/verify.py
    python3 research/work-items/RE-010-node115-name-clone-532fe80/verify.py --negative
    python3 -m unittest -v tests.test_action_dispatch_name_clone_115
    cd research/work-items/RE-010-node115-name-clone-532fe80; sha256sum -c MANIFEST.sha256

`--write` regenerates records.json and rebuilt.hex. offline.log records the
commands and outputs. No gate change.

Change types: non-ui
