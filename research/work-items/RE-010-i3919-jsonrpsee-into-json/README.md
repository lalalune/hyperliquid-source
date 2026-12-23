RE-010-i3919-jsonrpsee-into-json
================================

Status: node 115 FDE 0x2f1cd60 (256 B) is relocation-qualified against a rebuilt body: 216 / 216 bytes equal
outside 10 relocation operands, two builds agree. The body is the upstream jsonrpsee-core 0.26.1 function
MethodResponse::into_json (src/server/method_response.rs). One new window, component foundation, dependency
vendored-crates (published-crate code, not first-party credit). It was on the exchange-p02 allocation list by
address proximity only.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
--------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Reached from | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x2f1cd60 | 256 | 216 / 216 | 10 | GOT slot 0x64e21c0; indirect calls 0x16bff0e (FDE 0x16bff00), 0x2e3d3e5 and 0x2e3d57d (FDE 0x2e3cb60), all unregistered | node115-i3919-jsonrpsee-into-json-2f1cd60 (new) |

- The function has no direct call site. Its only reference is the R_X86_64_RELATIVE GOT slot 0x64e21c0.
- Body: if on_close is Some, the tokio oneshot Sender completes (lock cmpxchg sets VALUE_SENT unless CLOSED) and
  wakes the receiver when RX_TASK_SET is set without CLOSED, then releases its Arc; then the Extensions box
  (32-byte hashbrown map) is dropped and freed; the Box<RawValue> at +0x18/+0x20 is returned in rax:rdx.
- Operands bind to Arc::drop_slow (GOT, two), hashbrown RawTable drop 0x2f19d90, _rjem_sdallocx (GOT, two),
  drop_in_place::<http::Extensions> 0x2f1d740, _Unwind_Resume (two) and panic_in_cleanup (GOT, two). The table
  in operands.json was read from the linked #115 bytes (link destinations, not bytes copied into the rebuild);
  verify.py checks each rebuilt relocation against it by offset, kind and source symbol.
- Byte controls: each of the 256 linked bytes flipped is rejected (216 as instruction mismatch, 40 as linked
  operand); renaming any of the 10 source symbols is rejected.

Build
-----

probe/ is a cdylib that takes the address of MethodResponse::into_json (so ThinLTO keeps an out-of-line copy),
Rust 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, tikv-jemallocator 0.6.0. The lock pins
jsonrpsee-core 0.26.1, tokio 1.54.1, tracing 0.1.41 and tracing-core 0.1.34. #115's tokio is reported as 1.53.1
elsewhere; the oneshot code in this body is the same in both.

Negative results (exploration only: not reproduced by verify.py, not evidence)
-----------------------------------------------------------------------

- The neighbouring jsonrpsee-core proc_macros_support functions log_fail_parse (0x2f1dfe0, 498 B) and
  log_fail_parse_as_object (0x2f1e1e0, 351 B) rebuild at the right sizes only with tracing 0.1.40 or 0.1.41
  (0.1.44 gives 403 / 253 B, 0.1.45 gives 413 / 266 B), but the two stack slots of the tracing ValueSet and its
  value array are swapped against #115 in every variant tried (tracing-core 0.1.32 to 0.1.34, lto off, cgu 1).
  Not registered.

Unknowns
--------

- Which first-party RPC handlers own the three indirect call sites.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-jsonrpsee-into-json/verify.py
