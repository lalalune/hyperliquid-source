# RE-006: node 115 books action wrapper with event buffer

- Component: `orderbook` (issue 3915). Owner inferred: both FDEs sit among registered `l1/src/books.rs` windows and
  call the level lookup 0x3c11570 (registered as orderbook, books.rs:14:16). Their direct callers (0x556d0b0,
  0x556caa0) are dex_registry handlers, so the attribution to the books code rather than the registry is an inference.
- Target: Linux x86-64 `hl-node` 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: byte comparison for two complete FDEs, newly registered. Names and types are inferred. No gate change.

## Result

| FDE | Bytes | Rebuild | Raw-equal / relocation bytes |
| --- | ---: | --- | --- |
| 0x5af1de0..0x5af1fa4 | 452 | `St::run` (state layout with the books at +0x4858) | 424 / 36 |
| 0x5af1fb0..0x5af2174 | 452 | `St2::run` (state layout with the books at +0x3ce8) | 423 / 36 |

All non-relocation bytes are equal in both windows; relocation fields are left as the compiler emitted them (no
operand is filled in from the target). Each window has its own compiled body. Evidence: `rebuild.py`, `offline.log`.

## Observations (target disassembly)

- Arguments: sret (0x70-byte result), a pointer to a 20-byte user, a pointer to a moved 0x58-byte action, the state.
- GOT call 0x3c11570(&state+0x80, action word +0x38, &state+0x4648 / +0x3ad8) returns a pointer-sized value.
- An empty Vec (cap 0, ptr 8, len 0) of 0x2c8-byte elements is created (drop glue 0x5b0fa10 on unwind).
- Direct call 0x5a1d7d0 (shared by both copies): sret temporary, &state+0x4858 / +0x3ce8, and a context by pointer:
  action at +0, lookup result +0x58, &state+0x80 +0x60, state +0x68, &vec +0x70, state word +0x4540 / +0x39d0 at
  +0x78, user (20 B) at +0x80. The user is copied before the scalar stores.
- The Vec is moved to a temporary and passed with the state to 0x593be40 / 0x593cad0 (one per layout). That callee
  takes the Vec by value (it resets the moved-from slot) and reads state +0x80, +0x90, +0x7c0 / +0x1330.
- The 0x70-byte result is copied to the sret with aligned stores (the type is 16-aligned). Unwind paths: from the
  applier, drop the result unless its u16 tag is 0x1a2 (call 0x5b1b250); from 0x5a1d7d0, drop the Vec; from the
  lookup, drop the action (0x5b0cee0); a terminate block (panic_in_cleanup) follows the shared resume.
- The two FDEs differ only in the four state offsets, the applier callee and displacements.

## Rebuild devices (not recovered source)

- The wrapper is written out for two concrete state structs with a macro; the callees are stand-ins in the same
  crate (0x5a1d7d0, the appliers) or in another crate (the GOT lookup). Only their boundaries are modelled.
- Shape choices that the negatives pin (each cfg rebuilds and must not qualify):
  - `Ctx` is repr(Rust) with `user` declared first; rustc then lays it out as observed and emits the user copy
    first. repr(C) in memory order (cfg `neg_repr_c_ctx`) gives 455 B. The level is a reference (a niche field).
  - The stand-ins can unwind (cfg `neg_nounwind`: 437 B, no temporary, no landing pads).
  - The event type has a drop that can unwind (cfg `neg_plain_ev`: the terminate block moves).
  - The error type is 16-aligned (cfg `neg_align8`: movups stores) and has other owners in the same module, so its
    drop glue stays out of line and only the Ok test is inlined (cfg `neg_no_drop_users`: 440 B).
- The error enum variants are invented to give the observed size, alignment, niche and drop behaviour.
- Build: cargo release, rustc 1.95.0, opt-level 3, overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0.

## Unknown

What the action, the context callee and the event applier do, the meaning of the state word at +0x4540, the real
types, and which crate module holds the wrapper.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-event-wrapper/rebuild.py --self-test --source-negatives
    python3 tools/run_tests.py --only tests/test_orderbook_p03_event_wrapper_115.py
