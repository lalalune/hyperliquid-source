# RE-010 #3919 · Maker builder lifetime across fills and removal

Exchange and orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Continuation of b5b57795377e316c3e830fb09edaedfb79bb4efd. That trace ended
at a live maker quote. This independent static check follows a successful
size update and the ordinary slab removal branch. [Raw bytes and
operands](static.log) use ELF VAs and per-function RSP offsets. FDE ranges
bound disassembly only. No target execution or comparison masks.

## Observations

* For the empty child path at 0x23ebea0, descriptor +0x58 follows the
  two rest copies at 0x23ede4a and 0x23edea3 to +0x808. Four lanes
  reach +0x948, 0x78 into the order. Both 0x23ee9ca and 0x23eea45
  pass +0x410 after copying 0x110 bytes. Append at 0x23cd507 and
  vacant reuse at 0x23cd5a6 copy the full record after link writes.
  Only 56 bytes of the lanes belong to the builder, including padding.
* 0x23ecf38 selects book +0x88's buffer, stride 0x110. The maker quote
  tests +0x78 against 2^63. In contrast, 0x23ecb5d clones the incoming
  descriptor into scratch. Its capacity saved at +0x100 and pointer at
  +0xb98 feed 0x23edb20. This cleanup does not source the maker slot.
* On the filled-record edge, 0x23ed1d7 saves the slot at +0x48.
  0x23ed1ec subtracts the fill (+0xcd0 + 0x250) from slot +0xe0.
  The only direct RDI-relative store in the size helper is the qword
  at +0xe0 (0x25da414). The journal and level totals use separate bases.
  At 0x23ed5ce the same slot is reloaded. Nonzero skips the enqueue.
  Zero appends +0xf0 and +0xf8..+0x10b with byte 0 at record +0x1c.
  This is a local decision. The table at 0x5ec79c sends selector 3
  to 0x23ed8e9, while selector 0 can independently queue reason 2.
* On the 0x23edbc9 edge, two 0x90 copies carry the queue pointer/count
  from +0x178 through +0x7b0 to +0x6f8. After 0x23e4340, reason 0
  selects R9D = 1 for 0x23edc8e. Follow a successful same-order lookup
  with +0x660 equal to 3 at 0x23cf2e1. 0x23cf9e7 saves slot [8,0x110)
  at +0x98 before writing vacant tag 2 and the free link. The first
  word was held separately. Both 0x23cfca7 and 0x23d00e0 transfer the
  tail to +0x558, placing the descriptor at +0x5c8.
* After 0x23db9b0, 0x23cfcfd skips cloning for 2^63. Otherwise
  0x2322930 copies length × 32 bytes from the shares pointer into a
  new allocation, or returns (0,8,0) for zero length. The caller adds
  fee and 20 recipient bytes from +0x5e0 and +0x5e8. The earlier tag 2
  append at 0x23cfad3 is distinct from this tag 3 append at 0x23cfe8b.
  The latter stores the clone at record +0xb8, pointer +0xc0, length
  +0xc8, fee +0xd0 and recipient +0xd8, stride 0x2b8.
* 0x23cfea5 then copies +0x570 to +0x220 for 0xb8 bytes. This moves
  the original capacity and pointer to +0x278 and +0x280. On the
  non-2 cleanup arm at 0x23d02ca, doubled capacity zero skips release
  for absent and empty. Otherwise 0x23d0304 passes the original pointer
  and capacity × 32 to slot 0x64df4a0. The preceding shift by 3
  uses a different vector at +0x250.

## Interpretation and limits

This supports retaining the same builder on an ordinary partial fill
and separate journal ownership on successful removal. It assumes valid
nonaliasing storage, normal helper returns and no intervening replacement.
Allocation and release roles are inferred from the call pairs. The checks
cover selected operands, not all paths or heap contents. Later journal
destruction, other cancellation paths, helper side effects and unwinding
remain open. The spare-capacity case distinguishes length from capacity
synthetically. It does not claim placement produces spare capacity.

The Rust blocker persists. In src/node115-orderbook/src/matching.rs,
InsertOrderRequest has no builder and insert_order constructs OrderRecord
directly at the rest site. Adding a field in slab.rs alone would break
that literal. The matching file is outside this assignment. No invented
metadata or production changes. Next trace the tag 3 consumer before
connecting storage and the maker quote across that interface.

## Reproduction

[Offline summaries](offline.log) record before and after base revisions.
The integration tests cover existing size and slot behavior only. The
static checks reject a one-byte-short descriptor transfer and an eight-byte
source shift on both removal paths. An initial selection ended at 0x23cfeae
inside an instruction and was rejected. The last start is 0x23cfea8.

```sh
d=research/work-items/RE-010-node115-exchange-perp-match-entry/maker-lifetime-3919
make index fde-index
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/trace.py" | diff - "$d/static.log"
export CARGO_TARGET_DIR="$PWD/work/life3919/target"
cargo +stable test --locked --offline --manifest-path src/node115-orderbook/Cargo.toml --test integration -- --test-threads=1
```
