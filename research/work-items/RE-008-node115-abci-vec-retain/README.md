RE-008-node115-abci-vec-retain
==============================

One complete node #115 function, 0x3d98540..0x3d98658 (280 B), is a `Vec::retain` instance. Its only
direct caller is 0x3bec413 in 0x3bec320 (2,682 B; owners.tsv: lead component:abci, `callers.py`).
A rustc 1.95.0 rebuild of `probe.rs` reproduces every byte outside the 5 relocation fields, and every
relocation resolves to the same node #115 destination (`offline.log`). This is an alloc-crate body: it
is registered with `dependency: rust-alloc` and component abci (by caller) in
`research/byte-windows/dep-rust-alloc-l1map-dedup.json`. The element types in `probe.rs` are
layout-equivalent models, not the types of the node. 1 newly registered window, 280 B.

Observations (disassembly of the target body)
- Rows are 0x148 bytes. The enum discriminant is read at row+0x10: `sub rcx,0x86; cmovb rcx,0x14`,
  so the variant index is a niche in a u64 at row+0x10 starting at 0x86, with dataful variant 20.
- Rows whose variant is 0x39 (57) or 0x47 (71) are kept; the others are dropped with
  `call 0x3d8e910` on row+0x10 (a 4,365 B drop, not registered) and kept rows are moved down with a
  0x148-byte memcpy (GOT slot 0x64df508): the two-pass std retain (process_loop false, then true).
- An unwind path moves the unprocessed tail with memmove (GOT slot 0x64df568) and resumes
  (_Unwind_Resume 0x63f0a50): the element drop can unwind.

Inferences
- The row is 16 bytes of data without drop glue followed by an enum E of 0x138 bytes whose drop is a
  separate function; probe.rs models the row as `(u64, u64, E)`. The real types, the meaning of the
  two kept variants and the closure name are not determined by this body.
- The drop of E must be out of line and able to unwind. In the probe a `Box<dyn Fn()>` variant
  makes it unwind, and two other users (drop_one, drop_vec) keep it out of line.

Negative results (`negatives.py` and `verify.py`, output in `offline.log`)
- Without the unwinding variant: 237 B (no tail memmove or resume path).
- Without drop_one and drop_vec: 285 B; retain then calls the drop of the whole `(u64, u64, E)` row.
- Source controls: kept variant 58 instead of 57, pad of 34 words, a 135th value of the inner tag:
  each rejected.

Reproduce
- `python3 research/work-items/RE-008-node115-abci-vec-retain/verify.py` (`--static` rechecks committed
  bytes only); `callers.py`; `negatives.py`; `register.py`.
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`.
