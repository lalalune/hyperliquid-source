RE-006 node 115: book event retain_mut closure (id remap)

Scope: one function of node 115, 0x22f22a0..0x22f2466 (454 B), component orderbook (owner table: lead,
rule callers-first-party; its only caller is the registered Vec<event 0x2c8>::retain body 0x23171a0).

Result (offline.log): the harness in harness/ compiles, with rustc 1.95.0 and the settings in
harness/Cargo.toml (opt-level 3, thin LTO, codegen-units 32, jemalloc), to a body equal to #115 outside
relocation fields: 454 of 454 bytes, 427 raw-equal. The 27 other bytes are relocation fields: calls to
0x29ae560, 0x23023a0, 0x23211e0, 0x230af10, three memcpy GOT loads and the _Unwind_Resume PLT call. Each
call operand is checked to land on a function start of the recorded size. These four callees are not
reproduced by this build (their bodies differ); only their call sites are compared.

Observations (from the target bytes):
- The closure gets (&mut env, &mut event). Events are 0x2c8 bytes; the tag is a u64 at +0 with niche
  values 2..10 for variants 0..8; variant 7 holds the niche. Variants 0, 2, 3, 4, 5, 7, 8 are kept as is.
- Variant 6: if the byte at +0x29a differs from a captured byte, 0x29ae560(out, &payload, c1, c2) may
  return a replacement payload (0x2b8 B, tag 2 = none); the old payload is dropped (0x23023a0) and
  overwritten. Then the u64 ids at +0x100 and +0x228 that equal *old are set to *new (old reloaded after
  the first store, both capture pointers loaded first: a loop over the two fields fits this).
- Variant 1: an inner enum with a capacity niche at +0x8 has two record forms, X at +0x10 (flag byte at
  +0x110) and X at +0x8 (flag at +0x129); other forms are kept. If X.id (+0x70) equals *old, X (0xa8 B)
  is replaced by a clone of a captured template (0x23211e0; old value dropped by 0x230af10, with a
  landing pad that still writes the clone), X.f64 at +0x68 becomes the old value plus a captured f64,
  and the record is dropped from the Vec only when a captured u64 is non-zero and the flag byte is 1.

Inferences: the closure appears to move book records from one id to another (an old/new id pair is
captured), but the names of the types, fields and captures are not known. The model types in
harness/src/main.rs are invented; only layouts, capture order and control flow follow the target.
Build devices (not claims about the node): the stand-in converter conv, padding fields, the
never-inlined X::clone and the extra users in main that keep clone and drops out of line.

Unknowns: what 0x29ae560 computes, the real event and record types, the meaning of the flag byte.

Reproduce:
  python3 research/work-items/RE-006-node115-event-id-remap-closure/verify.py --rebuild --self-test
  python3 -B -m unittest tests/test_event_id_remap_closure_115.py
