# RE-008: drop of the server future 0x2a998b0

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probe is run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate with rustc 1.95.0 (ThinLTO, overflow checks, empty `CARGO_HOME`) twice. The complete .eh_frame
FDE, 1,651 bytes, equals the compiled body outside its 98 relocation fields: 1,297 bytes raw-equal, 0 non-relocation
differences. With the #115 destinations filled in, the body is the #115 FDE exactly. The result is the same with 1, 2, 4, 8
and 16 codegen units. Registered as node-runtime / rust-core.

## Observations (#115)

- Direct callers: 0x2a910ad in the boxed spawn 0x2a90fe0 (0x9a0-byte future) and 0x2af3d88 in 0x2ae3cc0.
- The state byte is at +0x998. State 0 drops three TCP streams (+0, +0x28, +0x50), a shared handle (+0x78), three records
  (+0x80, +0x98, +0xc8) with a shared handle between the last two (+0xc0), two shared locks (+0xf0, +0xf8) and the rejection
  log (+0x100). State 3 first drops three futures of 0x1c0 bytes (+0x430, +0x5f0, +0x7b0), a semaphore handle and permit
  (+0x110, +0x118) and a shared handle (+0x108), then the same fields. Other states own nothing.
- The cleanup calls that drop the second and third inner future have their own `panic_in_cleanup` block, so the three belong
  to one value with its own drop glue. Modelled as three separate fields the body is 1,645 bytes (the source control).

## Inference and unknowns

- `src/main.rs` is a layout model, not recovered source. All names are ours; the real future type, its locals and the type
  that joins the three inner futures (a tuple or a `join!`-like combinator) are not identified.
- Out-of-line callees are opaque stand-ins named after the #115 function they replace; only the call position and destination
  are checked. Three of them stand for glue that #115 calls on unwind paths and inlines on the normal one.

## Reproduce

    python3 -B research/work-items/RE-008-node115-alt-server-future-drop-2a998b0/verify.py
    python3 -B research/work-items/RE-008-node115-alt-server-future-drop-2a998b0/verify.py --self-test

Tests: `tests/test_alt_server_future_drop_115.py`. The crate is MIT.
