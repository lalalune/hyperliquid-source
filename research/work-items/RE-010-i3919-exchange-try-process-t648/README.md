RE-010-i3919-exchange-try-process-t648
======================================

Status: node 115 FDEs 0x50f9a90 and 0x50fb4e0 (291 B each, exact copies with the same callees) are
relocation-qualified against one rebuilt body (263 / 263 bytes equal outside 7 relocation operands; two
clean builds agree). The body is the Rust 1.95.0 sysroot generic core::iter::adapters::try_process, so
the two new windows carry dependency rust-core (component exchange, the owner of the callers). No
first-party credit. Partial; it does not close the exchange identity gate (3919).

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x50f9a90 | 291 | 263 / 263 | 7 | 0x5556678 in unregistered FDE 0x55556a0 | node115-i3919-exchange-try-process-t648-50f9a90 (new) |
| 0x50fb4e0 | 291 | 263 / 263 | 7 | 0x55591b8 in unregistered FDE 0x55581e0 | node115-i3919-exchange-try-process-t648-50fb4e0 (new) |

- Both bodies: residual byte 0x25, the 48-byte Map<vec::IntoIter<T>, F> copied into the shunt, the
  in-place collect alloc::vec::in_place_collect::from_iter_in_place 0x5962040, then on error the
  vector is dropped element by element (stride 0x288) through 0x5b13310 and freed with sdallocx.
- Relocation operands bind to 0x5962040, 0x5b13310 (registered window node115-foundation-drop-layouts-5b13310),
  the sdallocx GOT slot 0x64df4a0, _Unwind_Resume 0x63f0a50 and the panic_in_cleanup GOT slot 0x64df4c0.

Inferences
----------

- The items are Result<T, E> with T of 0x288 bytes and E a one-byte error whose Option None niche is
  0x25 (37 values). The probe stand-ins: T = [u64; 81] with an out-of-line Drop (the target calls the
  real drop glue 0x5b13310 of a type with two optional row vectors; the call site bytes are the same),
  E = a fieldless enum with 37 variants.
- The callers 0x55556a0 and 0x55581e0 are the two copies of the exchange outcome code labelled near
  "Adding an outcome to a question and settling its holders"; they are unregistered, so the exchange
  attribution of the callers is an inference.

Unknowns
--------

- The real T, E and the map closure.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-exchange-try-process-t648/verify.py
