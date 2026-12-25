# RE-010 · Four decimal texts to four amounts, node #115 0x4493270 (partial model)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Function: 0x4493270..0x4493913, 1,699 bytes, one FDE. No window is registered: the model is 28 bytes short.
- Owner: owners.tsv gives lead component:exchange. Its only users are three indirect calls through GOT slot
  0x64e6bf0, at 0x28d7858, 0x53968fa and 0x53a171a, inside the three 44 KB dex-registry action handlers
  (0x28cd7a0, 0x538cd30, 0x5397b50). It was on the evm-p01 part list only by address proximity; it is not evm code.
- The node binary was read as data and never executed.

Observations (from the bytes, see offline.log and model.rs)

- The argument is a struct of four String values, taken by value and moved to the stack. The result is a
  112-byte Result with a 16-bit tag; Ok has tag 0x1a2 and four u64 at +8, +0x10, +0x18, +0x20.
- For each text in order: a length above 100 bytes returns error 0x158 with a pointer to the string;
  otherwise 0x43099f0 (through the GOT; decimal text with f64 fallback, matched in
  RE-010-node115-l1-shared-decimal-fallback-byte-match) parses it and its error is returned unchanged;
  then the direct callee 0x42151f0 turns the Decimal into Option of u64 (it multiplies by 1e14 with
  rust_decimal mul_impl, requires a zero fraction and a non-negative value below i64::MAX).
  None returns error 0xf1 with byte 0x0c. That error value is built before the test and dropped on
  success through the out-of-line drop glue 0x44e0810, which is Option::ok_or with a constant (the 112-byte
  constant at 0x7d2810 is copied to the stack, then dropped).
- Then, with the four values a, b, c, d: d above 100,000,000,000,000 (1.0 at the 1e14 scale) is error 0xf1/0x0c;
  then a above c or c above b is the same error. Otherwise Ok(a, b, c, d).
- On every path the four strings are freed in the order d, c, b, a. The error exits share one drop chain;
  the success exit has its own.

What the model reproduces

model.rs is built with rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units and jemalloc.
compare.py rebuilds it and compares the convert symbol with the node bytes (offline.log):

- 1,671 bytes against 1,699; 324 instructions against 329.
- 320 of 329 instructions equal in order with numbers masked; 324 of 329 with registers masked too.
- The five extra target instructions are four stores of the parsed Decimal to a stack slice at rsp+2,
  one per text, right after each successful parse, and one reload of c before the Ok store. Everything
  else, including call order, error paths, constant handling and both drop chains, is the same.

Source shape that was needed (all of it inference)

- let Texts { a, b, c, d } = v; then the per-text steps written inline in the converting function
  (a macro here). In scratch builds (not in offline.log) a helper function per text, or a borrowing inner
  function, merged the error exits and was much further away.
- if text.len() <= 100 { Ok(()) } else { Err(..) } as the length check (the other polarities move the error
  block inline); the parse result used with plain ?; scale taking the Decimal by value;
  scale(d).ok_or(CONST) with a const error item.
- The range test as two statements: first d, then a > c || c > b.
- The Error stand-in needs a variant whose Drop writes to self; otherwise LLVM drops the constant in place
  from .rodata without the stack copy.

Open

- The four stores at rsp+2 and the reload. Tried without change: map_err, map, a let-bound result,
  a checked-parse helper, an inline(always) helper, a scale stand-in that can unwind, byte-array error variants.
- 0x42151f0 (355 bytes, listed on the vendored-crates lists) and the real Error type are stand-ins here.
- Names of the struct and fields are guesses. No gate changes.

Reproduce

  python3 -B research/work-items/RE-010-node115-four-decimal-texts-model/compare.py OUTDIR
  (cd research/work-items/RE-010-node115-four-decimal-texts-model && sha256sum -c MANIFEST.sha256)
