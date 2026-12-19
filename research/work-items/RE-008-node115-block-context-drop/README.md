# RE-008 #3926: drop glue for a 0x26b0-byte block-building context (4 copies, 5,160 B)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

- 0x2ab4180, 0x2c99a40, 0x2df9560 and 0x5a4cad0 are 1,290-byte masked twins (shape 3373ed0b9d), each the drop
  glue of one value of 0x26b0 bytes. 0x2c99a40 is also the drop slot of the vtable at 0x644b690. Callers:
  0x2ac3a80, 0x2ca6e30, 0x2e02d90, 0x5a52a00 and 0x5a57e10 (node-runtime code).
- Drop order and offsets read from the body: a byte buffer at 0x20 and an Arc at 0x38 released through the GOT
  (the db Table shape, as in RE-008-node115-three-table-drop); a head value at 0x48 tested with `js` (two or more
  empty states); an optional BTreeMap at 0x0 (u64 tag, out-of-line drop); two 0x908-byte values; an Arc at 0x1b18;
  an L1Map of 64-byte rows at 0x1b20; a value at 0x1b40 holding `Bytes` at +0x40 and an archive value at +0x330
  (its own drop is out of line only on the unwind path); two values at 0x1ec8 and 0x2278 with one shared drop;
  a Vec of 56-byte rows, a Vec of 192-byte events with an optional `Bytes` at +0x28, a BTreeMap, an L1Map of
  32-byte rows and a VecDeque of the same events.
- The call-site table (`lsda.py`, output in `offline.log`) sends calls made while unwinding to six terminate pads.
  The chain s1, s2, Arc (+0x353, +0x3d7..+0x3f6) goes to +0x40d, the L1Map drop at +0x3fd to +0x407 and the
  outer chain +0x49f..+0x4ff to +0x504, so these are three nesting levels: the leading fields up to the Arc at
  0x1b18, that group with the L1Map, and the outermost value.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, overflow checks, jemalloc, codegen-units 8, an upstream crate
for the two GOT-called Arc payloads) reproduces all four windows: 5,160 B, every byte outside relocation fields
equal, every relocation destination decoded (`python3 -B verify.py`; `--build` rebuilds; log in `offline.log`).
Field types are layout-equivalent representatives, not the node names. Build devices that are not claims about
the node: a second consumer of the two L1Map tree types (keeps `dying_next` out of line), extra users of the two
BTreeMap drops (keeps them out of line), and a leading capacity niche in the Bytes holder (fixes its place in
the outer layout).

`verify.py --controls` (logged): the head as a one-niche `Option`, no second tree consumer, or one codegen unit
each lose all four windows.

## Unknowns

- The real type names. Labels of callees name BuildBlockContext and L1ToEvm types from other packets; they are
  not verified here. Attribution to node-runtime follows the callers; the code is core drop glue
  (`dependency: rust-core`).
