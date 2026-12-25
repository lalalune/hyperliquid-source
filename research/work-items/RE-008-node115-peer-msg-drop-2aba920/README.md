# RE-008 #3926. drop_in_place of an outer consensus enum around the block message enum, 0x2aba920 (403 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: the captured binary is never run, and the probe is compiled but never run. No gate change.

## Result

`verify.py` builds `source/main.rs` with rustc 1.95.0 (opt-level 3, ThinLTO, 4 codegen units, saved objects) twice and takes
the compiled `core::ptr::drop_in_place::<main::Outer>` shim. It is 403 bytes, the length of the complete #115 FDE at
0x2aba920, and equals #115 outside its 12 relocation fields: 357 bytes raw-equal, 403 bytes equal outside relocations
(offline.log). The fields are filled with the #115 destinations and give the #115 bytes exactly. A single flipped byte is
rejected at every position outside the fields. A source control (0x38-byte row tail changed to 0x40 bytes) gives different
bytes. The window is newly registered in research/byte-windows/consensus-peer-msg-drop.json as
`node115-consensus-peer-msg-drop-2aba920`, component consensus with dependency `rust-core` (drop glue).

## Observations (#115)

- Outer discriminant from the qword at +0: `q ^ 0x8000000000000000` when q is negative, else 1.
- 1 (dataful): tail-calls 0x2abc3f0 with the whole value (registered as consensus `drop PeerView`).
- 0: the message enum at +8, with the same niche scheme as RE-008-node115-block-msg-drop-2df91e0. Its Box arm is inlined here:
  0x2ab6d40 (registered as consensus `drop Outbound`) on the box pointer, then a 0x190-byte free, with a pad that frees and resumes.
  Arc arm: drop_slow through GOT 0x64e4cb8. Rows arm: the same 0x1b0-byte row loop (0x2313280, 0x22fdb10, pad 0x230c050).
- Discriminants 2 and above return.
- The only direct caller is 0x2af8a5a in 0x2af77f0 (node/src/consensus/state.rs:210, consensus). verify.py checks the call site.

## Inference (layout model, not recovered source)

- `enum Outer { Msg(Msg), Big(Big), Empty }`. `Msg` is the 2df91e0 model with a real `Box<Payload>` (Payload Drop calls an
  opaque function). `Big` starts with a `ManuallyDrop<Vec<u8>>`, which gives the capacity niche at +0 without drop glue,
  and its Drop calls an opaque function. The real Big holds a PeerView, by the callee label, which this packet does not check.
- With the message enum inlined in a larger glue, the arm order (Rows, Arc, Box) differs from the out-of-line 2df91e0 copy
  (Box, Arc, Rows). The shim builds give both orders.
- These are stand-ins. The match shows the code shape, offsets and callees. It does not show the real types.

## Reproduce

    python3 research/work-items/RE-008-node115-peer-msg-drop-2aba920/verify.py
