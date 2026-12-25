RE-004 #3913 | Fees indexed distribution 0x3c1ae50: Wei alert and split-loop probe (partial: narrows, no window)

Component fees, Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only: the probe is compiled, never run, and the node is read as bytes. Nothing is registered or
withdrawn by this packet. The registered entry node115-fees-indexed-distribution-3c1ae50 (extent-mismatch,
RE-004-fees-indexed-distribution, compiled body 1264 B against 1320 B) is unchanged.

Target: 0x3c1ae50..0x3c1b378 (1320 B, 293 instructions), the FDE named in RE-004-fees-indexed-distribution.

Observed (compare.py prints each line in offline.log):
- All six diagnostic calls go through GOT slot 0x64e4ea8 with edi = 0. rsi is a core::panic::Location:
  l1/src/qtys/mod.rs:835:1 at the four additions (0x3c1af76, 0x3c1b08f, 0x3c1b335, 0x3c1b35c) and
  l1/src/qtys/impl_wei.rs:6:1 at the two subtractions (0x3c1b056, 0x3c1b070). The Location tells the
  sites apart; the first argument does not. The earlier packet's report_overflow(kind) passes 1 for subtraction.
- Split loop (0x3c1b1d0..0x3c1b305, disassembly and constants in offline.log): top-tested loop (cmp ptr, end at the head),
  the 20-byte recipient is copied to the stack before the fraction test, fraction = numerator / 100000.0 is
  tested against 1.01 (0x4590b8), the amount is computed, the pointer is advanced, and the same test is repeated
  (0x3c1b20d and 0x3c1b26a) before left.checked_sub(amount). On the skip edge the amount register is not
  written (an Option payload that is undefined on None). Clamp: product == +inf (0x459010) gives 0.0; product
  > 2^64 (0x459090) gives 2^64 (ucomisd/jbe, not minsd); then a saturating f64 to u64 cast (cmovb 0 / cmova MAX).
  Both credits call 0x3c1a250 directly (0x3c1b29b, 0x3c1b315).

Probe (probe/): a stand-in for the l1 quantity crate, hl_qtys, built from probe/ so that its Locations are the two
paths above. Wei AddAssign is expanded at mod.rs line 835, column 1, and Wei SubAssign at impl_wei.rs line 6,
column 1. Both are #[inline], and the alert quantity_alert(0, Location) is #[inline(never)] in that crate, so the
call is a cross-crate GOT call. Each probe/variants/*.rs replaces distribution.rs of the earlier packet in a copy of
src/node115-fees/indexed-credit/src/lib.rs (the pinned ledger source is not modified). packet_baseline.rs is that
earlier file, unchanged.

Result (offline.log; differing bytes are counted outside relocation fields at equal offsets, so frame-offset
shifts count fully):
  variant          size   insns  diff lines   note
  packet_baseline  1264   289    344          local report_overflow, kind 1 on subtraction
  then             1324   288    247          bool::then for the amount
  while_let        1324   288    247          same object as then
  let_else         1322   295    300
  then_some        1336   289    218          amount computed before the single test
  flat_map         1268   282    335          clamp and saturating cast equal to the node, single test
No variant reproduces the node's duplicated fraction test, so each one is still a single-check loop. Each is
within 16 bytes of the target size (the baseline is 56 bytes short), and then_some and then cut the normalized diff
from 344 to 218 and 247 lines. None is byte-equal. No window, credit or gate changes.

Inferred (not proved): the amounts are Wei quantities from the l1 qtys crate; the double test means the Option
amount crosses a block that LLVM does not thread (for example a loop header inside an iterator adaptor) in the
original source.

Unknown: the source form of the split loop; the stack layout differences in the first half (every variant puts
the lookup temporaries at other frame offsets than the node).

Reproduce: python3 research/work-items/RE-004-fees-indexed-distribution-wei-probe/compare.py [variant ...]
(rustc 1.95.0, offline vendored crates; about one minute).
