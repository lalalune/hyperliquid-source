# RE-006: node #115 0x2455120, derive(Clone) of the resting-order core

Status: **matches** outside relocation fields (592 B, 560 raw-equal, 32 masked bytes in 8 relocation fields,
8 of 8 relocation destinations bound). Registered as `node115-orderbook-order-core-clone-2455120`
(`research/byte-windows/orderbook-order-core-clone.json`), component `orderbook`. Static analysis only; the
probe is linked with the jemalloc symbols left unresolved and is never run.

## Observations (binary-backed; commands and outputs in offline.log)
- 0x2455120..0x2455370 (592 B) is a standalone `Clone::clone` of a 0xb8-byte record. Its two callers
  0x23e7280 and 0x23e7940 are indexmap clone code (owners.tsv: lead `crate:indexmap`, inventories orderbook
  and exchange). No registered window covered the extent on origin/main when this packet was made.
- The source in `order/src/lib.rs` and `clones/src/lib.rs`, built by `build.sh` (rustc 1.95.0, cargo release,
  thin LTO, overflow checks, default codegen-unit split, no external crates), gives a body equal to the target
  outside relocation fields. `match.py --object DEPS` checks a fresh build against `rebuilt.bin` and the
  recorded relocations; `match.py --verify` rechecks `match.json` against the target without a build.
- Relocations: two `_rjem_malloc`, two `memcpy`, two `alloc::raw_vec::handle_error`, one `_rjem_sdallocx`
  (GOT loads, bound through `.rela.dyn` to registered windows or GLOB_DAT) and `_Unwind_Resume` (PLT stub).
  `rebuilt.bin` holds the bytes as compiled; no field was filled from the target.
- Control (`build.sh OUT order/int-head`, then `controls.py`): with an integer payload in both variants of
  the 16-byte field at +0 the clone is 566 B and does not match.

## Inferences
- Layout, from the offsets the clone reads and writes: +0 a 16-byte two-variant enum with a u64 tag,
  +0x10 `Relationships {children: Vec<Oid>, parent, sibling: Option<Oid>}`, +0x48 `OrderDescription`,
  +0x58 `Option<OrderBuilderInfo>`, +0x90 limit px (NonZeroU64), +0x98 timestamp, +0xa0 reduce_only,
  +0xa1 `Option<Cloid>`, +0xb2 side. This is the resting-order core of the order book (the record recovered
  as `OrderCore<M>` in RE-005-i3912-indexmap-clones), hence component `orderbook`.
- #115 copies the +0 field as two general-register qwords. That happens when at least one variant payload is
  pointer-typed (a static reference here); integer payloads in both variants give one `movups` (control).
- `OrderBuilderInfo` fields are declared fee, shares, address. In a scratch harness (not part of this
  packet evidence) the orders address-first and shares-first gave other bodies.
- `clones::cc` (three clone sites, never inlined) only keeps the clone out of line. It is a build device, not
  a claim about the caller in the node.

## Unknowns
- What the +0 field really is. The packet proves only its ABI shape (u64 tag, a pointer-typed payload in at
  least one variant); the variant names and the static-reference payload are placeholders.
- The real caller (indexmap bucket clone) is not reconstructed here.
