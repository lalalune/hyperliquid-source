RE-002 node 115: anyhow no_backtrace copy at 0x16d4500, placed by five ErrorVTable slots (issue 11389)
=====================================================================================================

- Component `foundation`, dependency `vendored-crates` (upstream anyhow 1.0.86, MIT OR Apache-2.0); not first-party credit.
- Target `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data only.

Observations (`offline.log`)
- `bodies.bin` (3 B, `xor eax,eax; ret`) is bytes 242..245 of
  `research/work-items/RE-009-i3910-rocksdb-error-vtables/bodies.bin`, the Rust 1.95.0 ThinLTO rebuild of
  `anyhow::error::no_backtrace` from vendored anyhow 1.0.86. That packet's ErrorVTable (0x6408ba0) has six slots
  (object_drop, object_ref, object_boxed, object_downcast, object_drop_rest, object_backtrace) with no_backtrace at +40.
- #115 0x16d4500 has a 3-byte FDE with the same bytes. Five `.rela.dyn` RELATIVE slots point to it, each at +40 of a
  table (0x640a4a0, 0x640a4d0, 0x640a500, 0x640a530, 0x640a560) whose slots 0-4 are registered anyhow
  object_* windows, except 0x16bf930 (slot 0 of 0x640a500), which no window covers yet.

Inference
- 0x16d4500 is a ThinLTO-imported copy of the same `no_backtrace` symbol (non-generic), one of several in #115
  (0x1696020 is the RE-009 one). The match is raw-equal; the body was compiled, but its placement comes from the slot walk.

Registered: 1 byte window (3 B raw-equal), id `node115-i11389-anyhow-no-backtrace-16d4500`.
Reproduce: `python3 match.py` (reads files only). Unknowns: the five tables are not registered as data windows here,
and the E types of 0x640a500 / 0x640a530 / 0x640a560 are not identified.
