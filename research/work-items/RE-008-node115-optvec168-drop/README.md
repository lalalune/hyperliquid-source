# RE-008 #3926: drop glue for an optional head-and-rows value (0x2a93cb0, 0x2c82830)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

- 0x2a93cb0 and 0x2c82830 are 212-byte twins (shape b7805f4d02). Each has one caller, the node-runtime
  `drop_in_place::<S998>` at 0x2aaf230 and 0x2c95690.
- Each checks the first word against `i64::MIN` (the niche of an outer `Option`), calls an out-of-line
  drop of the first 0xb0 bytes (0x2ab4880 / 0x2c9a120), then drops a capacity-niche enum at +0xb0 holding a
  `Vec` of 0xa8-byte rows. Each row frees a byte buffer at +0x10 (capacity not zero) and one at +0x78 with a
  single signed test (`test rsi,rsi; jle`), which is what an `Option<String>` drop folds to.
  The unwind path drops the enum through 0x2abefc0 / 0x2ca2eb0.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin <O, overflow checks, jemalloc) reproduces both windows:
424 B, every byte outside relocation fields equal, every relocation destination decoded
(`python3 -B verify.py`; `--build` rebuilds; log in `offline.log`). The field types are layout-equivalent
representatives, not the node names: the head stands for whatever 176-byte value 0x2c9a120 drops.

Build fact: the folded `jle` test appears with `codegen-units = 2`. With 1 unit the register allocation
differs (201 B); with 3, 4 or 16 units the test stays `neg; jo; jae` (233 B). These probe sizes come from
development builds and are not in the log; `verify.py --controls` (logged) shows that 1 unit, 16 units and a
plain `String` row tail each lose both windows. `Option<Option<String>>` in the tail still matches at
2 units, so the exact tail type is not determined.

## Unknowns

- The real names of the head, the row and the enum. Attribution to node-runtime follows the only callers
  (owners.tsv: lead, callers-first-party); the code itself is core drop glue (`dependency: rust-core`).
