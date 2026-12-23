# RE-004: node 115 available-balance routine 0x446bdd0 (393 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x446bdd0..0x446bf59 | 393 B | 326 B | yes |

One **new window** `node115-re004-ntl-avail-assets-446bdd0`; the extent was not in the registry or shards before
(census.py refuses overlaps) and `overlaps.py` printed nothing after registration. A relocation-masked scan of every
393-byte FDE found no second copy.

## Shape (observed from the target disassembly)

`fn(self rdi, user &[u8;20] rsi) -> u64`:

1. reads the byte at self+0x509, copies the 20 user bytes to the stack and calls the local lookup 0x4716be0
   with `(self+0x60, &copy)`; a null result is replaced by the LazyLock value at 0x64fda80 (Once state 0x64fdaf8,
   forced through GOT 0x64df9f0 with the std once.rs:219:20 Location);
2. calls GOT 0x64e6d20 `(out, cfg, 0, 4, flag, self+0x148, self)` and reads two qwords of the 32-byte result;
3. converts the second with `i64::try_from(..).unwrap()` (sign test; Result::unwrap_failed GOT 0x64df6a0,
   Location l1/src/qtys/mod.rs:847:1) and subtracts it from the first with an overflow check: on overflow the
   saturated value is kept and the quantity alert GOT 0x64e4ea8 is called (edi=0, Location l1/src/qtys/impl_ntl.rs:70:1);
4. GOT 0x64e5ae8 `(user)` returning true gives 0; otherwise the local lookup 0x47171f0 `(self+0xa8, user)` gives
   `entry+0x48` or 0 when absent;
5. returns `max(ntl, 0) as u64` saturating-minus that value.

## Inferences (not proven by bytes alone)

* Locations were decoded from the target relocations (R_X86_64_RELATIVE) and the Location records; they are listed
  above as observations. That the two quantities are Ntl (signed) and Wei (unsigned) follows from the l1/src/qtys
  file names and the sign/overflow code, not from symbols.
* The GOT 0x64e6d20 result is 32 bytes: the negative control with a 24-byte result changes the frame and fails.
* Names (`avail`, `Ch`, `Cfgs`, `Ents`, `margin`, `is_special`, `hold`) are placeholders. What the callee computes,
  what the lookups key on beyond the user address, and what the constants 0 and 4 mean are **unknown**. Both local
  lookups and the three GOT callees are stubs here and are not matched by this packet.
* In the harness the GOT callee is the generic `margin<S>` in a second crate; that it is generic in the original is
  not established (only that the call goes through the GOT with this argument shape).

## Reproduce

    python3 research/work-items/RE-004-node115-ntl-available-balance/census.py --verify
    python3 research/work-items/RE-004-node115-ntl-available-balance/census.py --verify --rebuild
    python3 research/work-items/RE-004-node115-ntl-available-balance/compare.py DEPS_DIR

Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen-units=256 for hl_nb_l1, no external crates.
Harness source is `forbid(unsafe_code)` clean-room Rust under MIT.

## Commit title correction (audit 2026-12-17)

The landing commit 1414aa73e0 says "byte-for-byte". The evidence (table above, offline.log) is a
relocation-qualified match: 326/393 bytes raw-equal, every differing byte inside a relocation field.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location #115 loads. 0x446bdd0 loads l1/src/qtys/impl_ntl.rs:70:1 (Ntl subtraction) and l1/src/qtys/mod.rs:847:1 (Wei to Ntl conversion); the harness reported qtys/src/lib.rs. The separate quantity crate (hl_nb_qtys) now has its manifest in harness/l1/src/qtys with [lib] path = mod.rs, so rustc emits l1/src/qtys/... paths (checked in the built binary), and the macro invocations sit on those lines. Census rebuild unchanged (offline.log).
