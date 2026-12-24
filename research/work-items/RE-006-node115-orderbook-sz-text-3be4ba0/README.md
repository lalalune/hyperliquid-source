# RE-006: node 115 0x3be4ba0, size text to u64 with eight decimals (1 FDE, 1163 bytes)

- Component: orderbook (TWAP field readers; also called by the action-dispatch trailing-stop handler). Target:
  Linux x86-64 hl-node 115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Unrebased ELF VAs. Static analysis only; no
  captured program ran.
- Claim: **matches outside relocation fields**. 0x3be4ba0..0x3be502b is one complete .eh_frame FDE. The rebuilt
  body has the same 1163 bytes; 1080 are raw-equal and the other 83 lie in its 21 relocation fields (records.json,
  offline.log). The 21 fields bind 14 distinct targets one-to-one. No gate changes.

Observations (verify.py, records.json, offline.log)

- Signature: sret 0x70-byte Result (rdi), the owned String by pointer (rsi), dropped on every path. Ok writes tag
  0x1a2 and the u64 at +8; local failures write the unit variant 0xac.
- rust_decimal 1.36.0 Decimal::from_str_exact (GOT 0x64e95c0 -> 0x5c44210; Ok tag 6) and core f64 FromStr
  (0x64e0048 -> 0x16876b0) must both succeed; their errors are dropped and replaced by 0xac.
- The f64 goes to 0x1506710 (GOT 0x64e0a70), which returns a String. The decimal is normalized inline (the divide
  by ten loop) and formatted through Decimal Display (0x64e95c8 -> 0x5c449c0) into a String (fmt::Write vtable
  0x6476b78, panic text 0x7bc416 a Display implementation returned an error unexpectedly). The two strings are
  compared by length and bcmp; a mismatch gives 0xac.
- The original decimal (four dwords, not the normalized one) is copied to a fresh stack slot and passed by
  pointer to 0x421e9d0 (GOT 0x64e6468; the l1-shared decimal scaler) with mode 0 and 8 digits. Its error is
  passed through. An Ok value of i64::MAX or more gives 0xac; the eager 0xac value of ok_or is built and dropped
  through 0x3d08df0 on the Ok path.

Owner

- Callers: the four TWAP field readers reach it through GOT slot 0x64e4d00
  (research/work-items/RE-006-twap-content-2037380), and the trailing-stop handler calls it for the size text
  (research/work-items/RE-010-node115-trailing-stop-handler). The owners table says lead / sysroot:alloc by
  library location (the string.rs panic location of the inlined to_string); the callers show first-party code.
  Registered under orderbook, the TWAP owner and the module whose list held it.

Source (harness/)

- src/main.rs sz::sz_from_text is the rebuilt function. Names are ours. Behaviour matches the action-dispatch
  model in src/action-dispatch/src/trailing_stop.rs (quantity).
- Build devices, not claims about the node source layout: ext/src/err.rs is the L1Error layout model of
  RE-010-node115-action-dispatch-hash32-parse-44daf80 with Bad = 0xac; wire_size and scale in ext/src/lib.rs are
  stand-ins for 0x1506710 and 0x421e9d0, in a separate crate so the calls are GOT calls (their bodies are not
  compared); fixed() takes the decimal by value so the scaler gets a pointer to a fresh copy, which keeps the
  parsed decimal in registers as #115 does (offline.log lists the variants without these devices).
- rustc 1.95.0, ThinLTO, codegen-units 5, opt-level 3, overflow checks, tikv-jemallocator 0.6.0, rust_decimal
  1.36.0 (default features off), arrayvec 0.7.6, num-traits 0.2.19 (harness/Cargo.lock).

Reproduce

    python3 research/work-items/RE-006-node115-orderbook-sz-text-3be4ba0/verify.py            (recorded check)
    python3 research/work-items/RE-006-node115-orderbook-sz-text-3be4ba0/verify.py --rebuild  (rebuild from source)

verify.py also checks every callee GOT slot target, the panic text and seven negative controls (flipped byte,
truncated body, shifted target, missing relocation, split operand binding, wrong callee, swapped callees).

Unknowns

- The real names of the function, its error variant and the two callees; whether the node source passes the
  decimal by value or makes the copy some other way (only the copy is observed).
