# RE-004 node 115 token-volume total 0x3c1ec40

Result: **matches, relocation-qualified**. One full FDE, 0x3c1ec40..0x3c1eded
(429 B): 417 bytes are raw-equal and the other 12 are the three bound
relocation fields. verify.py also rejects all 429 one-bit corruptions of the target body.
Source: src/node115-fees/src/referral_total.rs, rustc 1.95.0,
--crate-type=lib --edition=2021 --emit=obj -Copt-level=3 -Coverflow-checks=on.
Commands and outputs: offline.log.

## Observations (from the pinned binary)

- FDE 0x3c1ec40..0x3c1eded. No direct call or jump targets it. The only
  dynamic relocation with this address is the RELATIVE slot 0x64e8bb8. The
  only use of that slot is call [rip] at 0x2f107ff. The caller passes the
  result of 0x2eeae10 and compares the return value with 0xf423f (999_999).
- The function reads a two-arm ledger at rdi+0xa0..+0xb8. A capacity word of
  i64::MIN (neg sets OF) selects a tree with root, height and count at +0xa8,
  +0xb0 and +0xb8. The tree arm calls 0x37c6220 directly. The other arm walks
  the two ring slices of 56-byte pairs and reads the value word at pair+8.
- A carry calls the GOT slot 0x64e4ea8 (RELATIVE to 0x4524e40) with edi=0 and
  rsi=0x646e990, a Location for l1/src/qtys/impl_ntl.rs:682:1. The sum then
  saturates through cmovb with -1.
- The same ledger shape is already inlined in 0x3c17390
  (RE-004-node115-referral-volume) and 0x3c154d0 (RE-004-node115-stake-delta).

## Inferences

- The ledger is an enum of VecDeque<(u64, V)> and BTreeMap<u64, V>, with a
  48-byte V whose first word is summed. The names are projections.
- In the original, 0x37c6220 sits in another codegen unit. Its caller therefore
  cannot assume the iterator pointer stays private. The stand-in tree_next
  models this with std::hint::black_box on the pointer.
  Negative control: with plain rows.next(), LLVM clones a deque-only loop
  (589 B, not relocation-qualified). verify.py rebuilds this variant every run.

## Unknowns

- The real names and the remaining 40 bytes of the value are unknown. The
  meaning of the 999_999 comparison in 0x2f107ff is also unknown.
- The bodies of 0x37c6220 (std BTreeMap iterator) and 0x4524e40 (report hook)
  are not compared here. Unwind equivalence is not claimed; only the FDE extent
  is checked.
