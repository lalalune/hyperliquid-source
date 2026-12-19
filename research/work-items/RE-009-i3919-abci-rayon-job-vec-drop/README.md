RE-009-i3919-abci-rayon-job-vec-drop
====================================

Status: node 115 FDE 0x5640540 (188 B) is relocation-qualified against a rebuilt body: 164 / 164 bytes equal
outside 6 relocation operands, two builds agree. The body is the Rust 1.95.0 drop glue
core::ptr::drop_in_place::<Option<Vec<T>>> for a 24-byte T whose drop is out of line and may unwind. One new
window, dependency rust-core, component abci (the owner of the element type). No first-party credit. Partial.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
--------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x5640540 | 188 | 164 / 164 | 6 | 0x5448896 in FDE 0x5448770, 0x5448fc2 in FDE 0x5448ea0 (both unregistered) | node115-i3919-abci-rayon-job-vec-drop-5640540 (new) |

- None is the capacity niche (i64::MIN): the body returns at once. Otherwise each element is dropped by a call
  to 0x5b0c670 and the buffer is freed with sdallocx (size 24 * capacity); the landing pad drops the rest of
  the elements, frees, and resumes; a panic there calls panic_in_cleanup.
- Operands bind to 0x5b0c670 (two calls; registered window node115-fp-abci-batch-input-vector-drop-5b0c670),
  the sdallocx GOT slot 0x64df4a0 (two), _Unwind_Resume 0x63f0a50 and the panic_in_cleanup GOT slot 0x64df4c0.
  These are the link-time destinations checked in the target, not bytes copied into the rebuild.
- Byte controls: each of the 188 linked bytes flipped is rejected (164 as instruction mismatch, 24 as linked
  operand); renaming any of the 6 source symbols is rejected.

Inferences
----------

- The owner table (RE-001-node115-function-owners) puts both callers in rayon_core job.rs (StackJob code), so the
  Option<Vec<T>> is state carried by a rayon job; the element drop 0x5b0c670 is registered under abci, hence
  component abci with dependency rust-core.
- The probe's T24 ([u64; 3] with a Drop that may panic) stands in for the real element; the call site bytes are
  the same whether the callee is T::drop or drop_in_place::<T>.

Unknowns
--------

- The real element type and the job closure that holds the vector.

Reproduce
---------

    python3 research/work-items/RE-009-i3919-abci-rayon-job-vec-drop/verify.py
