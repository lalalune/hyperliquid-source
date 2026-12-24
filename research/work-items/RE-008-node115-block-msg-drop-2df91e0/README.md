# RE-008 #3926. drop_in_place of a consensus message enum (boxed message, Arc, or block rows), 0x2df91e0 (334 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: the captured binary is never run, and the probe is compiled but never run. No gate change.

## Result

`verify.py` builds `source/main.rs` with rustc 1.95.0 (opt-level 3, ThinLTO, 4 codegen units, saved objects) twice and takes
the compiled `core::ptr::drop_in_place::<main::Msg>` shim. It is 334 bytes, the length of the complete #115 .eh_frame FDE
at 0x2df91e0, and equals #115 outside its 11 relocation fields: 292 bytes raw-equal, 334 bytes equal outside relocations
(offline.log). The fields are filled with the #115 destinations and give the #115 bytes exactly. A single flipped byte is
rejected at every position outside the fields. A source control (0x38-byte row tail changed to 0x40 bytes) gives different
bytes. The window is newly registered in research/byte-windows/consensus-block-msg-drop.json as
`node115-consensus-block-msg-drop-2df91e0`, component consensus with dependency `rust-core` (drop glue).

## Observations (#115)

- The first qword is a Vec capacity with a niche. The discriminant is `cap ^ 0x8000000000000000` when cap is negative,
  and 2 otherwise.
- 0: tail-calls 0x2e00890 with the pointer at +8. 0x2e00890 drops a 0x190-byte value and frees it, so it is the drop of a
  Box whose argument LLVM promoted from `*mut Box<T>` to the box pointer.
- 1: decrements the strong count of the Arc at +8, then tail-calls drop_slow through the GOT slot 0x64e4cb8 (RELATIVE 0x5a8e7c0).
- 2: a Vec of 0x1b0-byte rows (ptr +8, len +0x10). For each row it calls 0x2313280 (registered as the consensus block Header drop)
  on +0 and 0x22fdb10 on +0x178. Then it frees cap*0x1b0 through `_rjem_sdallocx` (GOT 0x64df4a0, RELATIVE 0x635de30).
  The landing pad drops the row tail, then the remaining rows through 0x230c050 (a two-field glue, second field at +0x178),
  then frees the buffer and resumes. A second pad calls panic_in_cleanup (GOT 0x64df4c0, RELATIVE 0x1680cab).
- Any other discriminant returns, so the enum has at least one variant after the Vec variant with nothing to drop.
- The only direct caller is 0x2e1112d in 0x2e098e0 (node/src/consensus/mempool.rs:358, consensus in owners.tsv.gz).
  verify.py checks the call site.

## Inference (layout model, not recovered source)

- `enum Msg { Boxed(BoxRaw), Shared(ArcRaw), Rows(Vec<Row>), Empty }` with `#[repr(C)] Row { head: Head, tail: Tail }`.
  Head is 47 qwords and Tail is 7 qwords. Their Drop impls call inline(never) functions in the same crate, which may unwind,
  so they give direct calls and the #115 landing pads.
- `ArcRaw` decrements the strong count, then calls an `extern "C"` drop_slow, which gives the GOT tail call.
- The shim is emitted through `drop_in_place::<Msg>` as a function pointer, not inlined into a wrapper. Its noalias argument
  keeps the capacity in r12 instead of reloading it. In earlier scratch builds, which inlined the glue into a wrapper and
  are not committed, three variants lacked the #115 `cmp 2; jne ret`, and the wrapper ordered the arms 2, 1, 0.
  Only the shim build is committed and checked.
- These are stand-ins. The match shows the code shape, offsets and callees. It does not show the real payload types.

## Not established

- The real enum and field names. Whether the no-drop tail is one variant or several (only one was built as a shim).

## Reproduce

    python3 research/work-items/RE-008-node115-block-msg-drop-2df91e0/verify.py
