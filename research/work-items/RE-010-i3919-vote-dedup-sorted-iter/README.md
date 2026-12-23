RE-010-i3919-vote-dedup-sorted-iter
===================================

Status: node 115 FDE 0x4d574e0 (401 B) is relocation-qualified against a rebuilt body: 357 / 357 bytes equal
outside 11 relocation operands, two builds agree. The body is the Rust 1.95.0 generic
<alloc::collections::btree::dedup_sorted_iter::DedupSortedIter<K, V, vec::IntoIter<(K, V)>> as Iterator>::next
that BTreeMap::from_iter runs for bulk_push 0x4cb6b80 (VoteGlobalAction keys). One new window, component
foundation (as the registered caller), dependency rust-alloc: upstream generic, not first-party credit. Partial.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
--------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites | Window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x4d574e0 | 401 | 357 / 357 | 11 | 0x4cb6d42 in node115-p02-decode-4cb6b80 | node115-i3919-vote-dedup-sorted-iter-4d574e0 (new) |

- Rows are 0x130 bytes (key 0xf0, value 0x40 at +0xf0); the peeked slot uses the key's u64 tag niche
  (0x86 = no row, 0x87 = not peeked); the vec::IntoIter cursor and end are at +0x138 and +0x148.
- Operands bind to the registered VoteGlobalAction::eq 0x4e08ed0 (node115-alt-vote-ordering-4e08ed0), the key
  drop 0x4df9000, the value drop 0x4deca90 (two), the row drop 0x4df0a30 (landing pad of eq), _Unwind_Resume,
  and the GOT slots of memcpy (two), memmove and panic_in_cleanup (two). These are link-time destinations checked
  in the target, not bytes copied into the rebuild.
- Byte controls: each of the 401 linked bytes flipped is rejected (357 as instruction mismatch, 44 as linked
  operand); renaming any of the 11 source symbols is rejected.

Inferences
----------

- The probe's K and V are stand-ins with the node's sizes and niche. What decides the bytes: the eq call may unwind
  (it reaches L1Map eq helpers in the node), so the pending row has a landing pad that drops it; the key drop is out
  of line and may unwind, so the value drop has a pad too. With a key whose drop is inlined or an eq that cannot
  unwind the body changes (exploration: 468 B with an inlined key drop; the RE-008-node115-vendored-p02-decoders
  harness gives 381 B with its non-unwinding stand-in eq).

Unknowns
--------

- The value type (64 bytes, drop 0x4deca90) beyond its size.

Reproduce
---------

    python3 research/work-items/RE-010-i3919-vote-dedup-sorted-iter/verify.py
