# RE-007 #3916 • ring rows through the spot available guard

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Replayed on 4e0eb2d12217267c29a172bc161eb2942ab1fb92. Independent MIT changes in
src/node115-risk-spot-balance-guards/src/selection.rs and tests/collector_ring.rs.
No new dependencies. Static observations and bounded semantic reconstruction.

## Evidence

Previously the keys and the amount fold were separate and the latter took
preselected amounts. guarded_ring joins them around an explicit collector
and guard boundary. offline.log preserves raw #115 bytes and Intel decoding
for ELF VAs [0x3bf467e,0x3bf48ac), inside FDE [0x3bf4430,0x3bf48df)
verified via the parent packet's .eh_frame parser.

* 0x3c6ddd0 returns into rsp+16. When the first word differs from
  0x8000000000000000, 0x3bf46e7 splits the ring by capacity, head and
  length. Scaled pointer differences use 5 times 8. Iterator tag 2 at
  0x3bf473d selects the two spans. 0x3bf479f swaps in the second span.
  At 0x3bf47c0 the next row advances by 40. RDX is row+24 and the
  loaded amount is [RDX+8]. Null RAX ends iteration.
* Carry at 0x3bf47e7 calls via 0x64e4ea8 with EDI zero, then CMOVB
  saturates. RCX, RDX and R8 at 0x3bf4837 supply the second token,
  second user and total to 0x3bf4950. On result tag 1 the next byte
  propagates to output+8 alongside the error discriminant, with nonzero
  ring capacity freed using size 40 times capacity. Otherwise two XMM
  copies forward the original four words irrespective of guard payload.

## Reproduce

From repo root on Linux AMD64 with rustc 1.95.0 (59807616e 2026-04-14)
and Capstone 5.0.7, using the existing Cargo.lock

    p=research/work-items/RE-007-node115-risk-spot-balance-guards
    python3 "$p/collector-ring/replay.py" | diff -u "$p/collector-ring/offline.log" -
    python3 "$p/collector-selection/replay.py" | diff -u "$p/collector-selection/offline.log" -
    cargo test --offline --locked --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml --release

216/216 Rust cases passed against a u128 reference using decoded row
width and amount displacement (8 starting shifts, 9 lengths, 3 outcomes).
The error 0xf3 is a synthetic propagation control. Both wrong-field and
lost-error changes failed. Selection replay matched. Ten tests passed,
including a physically split ring with allocation retained and the existing
missing-user guard wrapper for 0 and 1 wei.

## Limits

This models valid initialized rows with VecDeque. The callbacks stand for
collection, reporting and balance lookup. The wrapper test only interprets
its flattened result for a known zero balance. No captured execution, ABI
or allocator equivalence, compiled match, relocation masking, registration
or gate change. Next resolve the non-ring 0x37c2ef0 iterator and drop path.
