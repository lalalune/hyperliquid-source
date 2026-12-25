# RE-005 · Node #115 vec::IntoIter<T72>::clone 0x27881a0 (unmatched extent-mismatch candidate)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Issue #3929 (serialization part list p01). Component action-dispatch (owner table RE-001: lead
component:action-dispatch, callers-first-party; callers 0x2c2a387 and 0x2c2a96c). Not serialization code.

## Result (records.json, offline.log)

| Extent | Node bytes | Rebuilt bytes | Node instrs | Rebuilt instrs | Mnemonic LCS | Operand-exact LCS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x27881a0..0x278837c | 476 | 441 | 115 | 109 | 106 | 75 |

Not a match: the lengths differ, so the window is registered with comparison_mode extent-mismatch and
counts only as a comparison. No gate changes.

## What the code is (observation from the target bytes)

<alloc::vec::IntoIter<T> as Clone>::clone: rsi = &IntoIter {buf, ptr, cap, end}; it allocates
(end-ptr) bytes (72-byte elements, align 8) and copies each element field by field, then returns the
new Vec as an IntoIter. Element T (72 B) as read and written by the body:
u64 @0 and @8 (an enum copied as two qwords), u64 @0x10, u8 @0x18, enum tag @0x19 (tag 2 copies 6
payload bytes @0x1a), 16 bytes @0x20, u8 @0x30, u8 @0x31, Option-like tag @0x32 (tag 1 copies 16
bytes @0x33). The payload copies are conditional, with stale stack slots for the other variants.

## Source (src/main.rs) and what it reproduces (inference from trial builds)

Stand-in types (names unknown): T<X>{i: In<[u8;6]>, s: Option<X>, a, b: u64, f, g: bool,
h: Option<[u8;16]>}, In<Y>{c: u64, d: u8, k: K<Y>}, enum K<Y>{A, B, C(Y)}, all derive(Clone),
used as T<u64>. Keeping T generic over a real field keeps T::clone polymorphic in MIR, so the K and
Option matches reach LLVM as branches; concrete types fold the copy branch-free (268-295 B in
earlier trial builds, not logged here).

Residual (offline.log, compare.py --diff): #115 loads In.c (+0x10) and In.d (+0x18) inside BOTH K
arms, in a different order per arm; the rebuild loads c and d once in the common loop body.
The rest of the diff is register choice. Earlier runs (worker notes, not evidence here) tried In/T
field orders, newtypes, manual Clone impls and -Zinline-mir=no without removing this difference.

## Reproduce

    bash build.sh $TMPDIR/b72          (rustc 1.95.0, thin LTO, codegen-units 16, jemalloc)
    python3 compare.py --generate $TMPDIR/b72/release/intoiter72
    python3 compare.py --check         (no build; recomputes records.json from rebuilt.bin)
    python3 compare.py --diff

The same element shape and clone body appear in 0x5968b60 (slice to_vec, abci part list; not registered here).
