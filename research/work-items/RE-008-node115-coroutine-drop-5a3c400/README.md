# RE-008 #3926. drop_in_place of an async block holding Vec<Split> values, 0x5a3c400 (340 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: the captured binary is never run, and the probe is compiled but never run. No gate change.

## Result

`verify.py` builds `source/main.rs` with rustc 1.95.0 (opt-level 3, ThinLTO, 4 codegen units, saved objects) twice and takes
the compiled `drop_5a3c400`. It is 340 bytes, the length of the complete #115 .eh_frame FDE at 0x5a3c400, and equals #115
outside its 15 relocation fields: 297 bytes raw-equal, 340 bytes equal outside relocations (offline.log). The fields are filled
with the #115 destinations and give the #115 bytes exactly. A single flipped byte is rejected at every position outside the
fields. A source control (flag offset 0x19a changed to 0x19c) gives different bytes. The window is newly registered in
research/byte-windows/node-runtime-coroutine-drop-5a3c400.json as `node115-node-runtime-coroutine-drop-5a3c400`,
component node-runtime with dependency `rust-core` (drop glue).

## Observations (#115)

- The state byte is at +0x198. State 0 drops a 24-byte Vec at +0 (cap +0, ptr +8): `<Vec<Split> as Drop>::drop` 0x5b4c550
  (registered, consensus), then frees cap*16 through `_rjem_sdallocx` (GOT 0x64df4a0). Its pad frees the buffer and resumes.
- In state 3, when the bytes +0x190 and +0x188 are 3, a two-arm Arc enum (tag byte +0x118, pointer +0x120) is released.
  A nonzero tag goes to drop_slow GOT 0x64dfdc8 (RELATIVE 0x5ce8da0), zero to GOT 0x64dfdb8 (RELATIVE 0x5ce86d0).
  Then 0x5a52490 drops +0x128.
- State 3 then clears flag +0x19a, drops the Vec at +0x48 (0x5b4c550, then the free), and clears flags +0x199 and +0x19b.
- Cleanup: the +0x128 drop, flag +0x19a, `drop_in_place` of the +0x48 Vec through 0x5a4d1a0 (registered core glue), the flags,
  and resume. Each cleanup call has its own panic_in_cleanup terminate pad (GOT 0x64df4c0).
- Direct callers: 0x5a49f50, 0x5a4a0c7, 0x5a4a127, 0x5a839ed, 0x5a84455 (in 0x5a82670, node/src/gossip_config.rs, node-runtime),
  0x5a89ab9, 0x5a8a0a1 (in 0x5a897e0, node/src/nv_stream.rs, node-runtime). There is also a tail jump from 0x5a3d38f.
  verify.py checks the 7 call sites.

## Inference (layout model, not recovered source)

- Raw-offset stand-in with drop guards, as in RE-008-node115-coroutine-drop-2a93410, whose nested Arc enum and +0x128 value
  have the same shape. `Rows` wraps a std `Vec<[u64; 2]>`, with a Drop that calls the opaque element drop. With a hand-written
  buffer type, LLVM duplicates the state-0 resume block, which #115 does not.
- Two shapes are needed to get the #115 cleanup. The nested part sits in its own plain function (`inner3`), which gives the
  separate terminate pad. The normal path forgets the +0x19a / +0x48 guards and drops the Vec inline. The unwind path calls an
  out-of-line Vec drop (`drop_5a4d1a0`). In #115 the same split comes from the coroutine drop elaboration.
- These are stand-ins. The match shows the state machine, offsets, flags and callees. It does not show the real future type.

## Reproduce

    python3 research/work-items/RE-008-node115-coroutine-drop-5a3c400/verify.py
