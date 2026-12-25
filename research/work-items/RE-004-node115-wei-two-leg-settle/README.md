# RE-004: node 115 two-leg Wei settle routine (2 FDEs, 742 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x2c619b0..0x2c61b23 | 371 B | 343 B | yes |
| 0x55debb0..0x55ded23 | 371 B | 350 B | yes |

**Retired (rule h):** the 0x55debb0 window left the registry in RE-004-node115-rule-h-retire. The direct call
reaches 0x55e16d0 (8,338 B), a different function from 0x2c62820 (8,258 B) called by the first copy, so the
shared source does not build that body. Only 0x2c619b0 stays credited.

One compiled body (harness symbol `wr::Eng::settle`) matches both complete .eh_frame FDEs. Only relocation
fields differ: the 0xf8 memcpy GOT call, the cross-crate `filled` GOT call 0x64e7e60, the alert GOT call
0x64e4ea8, the alert Location 0x6487478, and the direct call to the local quote callee (0x2c62820 in the first
copy, 0x55e16d0 in the second). These are **two new windows** (prefix `node115-re004-wei-settle-assets-`);
`overlaps.py` printed nothing after registration, and neither extent was in the registry or the shards before.

## Shape (observed from the target disassembly)

`fn(self rdi, user &[u8;20] rsi, a rdx, amount rcx, flag r8b, b r9, c [rsp+8]) -> u64`:

1. builds a 0x40-byte request on the stack (leg tag 2 + amount at +0/+8, b +0x10, c +0x18, a +0x20, the 20 user
   bytes at +0x28, flag +0x3c; stores in the order user, a, leg, flag, b, c) and calls the local quote callee
   `(out, self, &req)`; a dword tag 3 at offset 0 of the 0xf8-byte result means none and the routine returns amount;
2. otherwise moves the result into a new local and calls GOT 0x64e7e60 `(&moved, b, c) -> u64`;
3. Wei SubAssign: on underflow calls the quantity alert (edi=0, Location 0x6487478) and returns 0;
   if the difference is zero returns 0;
4. repeats with leg tag 1 and the remainder; a none result returns the remainder; otherwise subtracts again with the
   same SubAssign alert and returns the result.

## Inferences (not proven by bytes alone)

* records.json of RE-004-node115-assets-closure lists only `l1/src/qtys/impl_wei.rs` for both FDEs; the alert
  Location is the Wei SubAssign site impl_wei.rs:6:1 already used by RE-004-node115-spot-balance-apply-delta.
* `b` and `c` are references (a niche-carrying field type is what places them before `a` in rustc layout while
  keeping declaration-order stores; the negative control with `a` declared last moves the `a` store and fails).
* The leg is a 16-byte enum (8-byte tag + Wei); the quote result is `Option<T>` with a 4-byte tag niche at offset 0.
* Names (`settle`, `Req`, `Leg`, `Quote`, `filled`, `a`/`b`/`c`/`flag`) are placeholders. What the two legs mean,
  which types b and c are, and what the quote callee computes are **unknown**.
  The quote callee and GOT 0x64e7e60 are stubs here and are not matched by this packet.

## Reproduce

    python3 research/work-items/RE-004-node115-wei-two-leg-settle/census.py --verify
    python3 research/work-items/RE-004-node115-wei-two-leg-settle/census.py --verify --rebuild
    python3 research/work-items/RE-004-node115-wei-two-leg-settle/compare.py DEPS_DIR

Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen-units=256 for hl_ws_l1, no external crates.
Harness source is `forbid(unsafe_code)` clean-room Rust under MIT.

## Commit title correction (audit 2026-12-17)

The landing commit 62c49a41c8 says "byte-for-byte". The evidence (table above, offline.log) is a
relocation-qualified match: 343/371 (0x2c619b0) and 350/371 (0x55debb0) bytes raw-equal, every differing byte inside a relocation field.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location #115 loads. 0x2c619b0 loads l1/src/qtys/impl_wei.rs:6:1 (Wei subtraction), while the harness reported qtys/src/lib.rs. The separate quantity crate (hl_ws_qtys, kept separate to model the cross-unit call) now has its manifest in harness/l1/src/qtys with [lib] path = mod.rs, so rustc reports l1/src/qtys/... paths (a [lib] path of ../l1/src/qtys/mod.rs is not normalised and gives qtys/../l1/...). The subtraction macro is invoked on impl_wei.rs line 6. Census rebuild unchanged (offline.log).
