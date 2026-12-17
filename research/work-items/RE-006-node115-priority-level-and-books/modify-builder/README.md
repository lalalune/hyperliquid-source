# RE-006 #3915 · Builder terms on ordinary perpetual replacement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review of `11d3a73110bbd4347b4214a229114696d0a3e79e` on
`0f1ee09650928d5de1e643c9a9dc8516348292bc`. Both have the same
orderbook tree. On the traced live hit, **retain the previous terms**.
An absent builder stays absent. An allowed miss places without a builder.
The new order supplies no fresh terms on these branches.

## Static observations

[Selected instructions](static.log) use ELF VAs and local post-prologue
RSP offsets in hex. FDEs bound decoding. The three #3919 probes at the
end replayed byte-for-byte, including the shifted-offset negative control.

1. At 2703271 the ordinary collector reads a pointer from RSI+28.
   At 270335b only 2^63 skips the payload. Otherwise the length at +10
   becomes capacity, even for zero, and the nonempty copy uses stride 32.
   The descriptor starts at stack 130, relative +60 to RDX at 270354a.
   2c6a715 copies from that offset via 1e8 to 170 relative to frame
   base 110, again +60. Both 2c6a905 and replacement 2c2780f call
   2c3a010. Its three forwarding sites pass the stacked pointer in RSI.
   The [rest trace](../../RE-010-node115-exchange-perp-match-entry/maker-builder-3919/)
   carries +60 via R8+18 to descriptor +58 and live slot +78.
   Assume successful [approval](../../RE-010-node115-exchange-builder-fees/),
   risk and rest with empty children.
2. Rest also produces the lookup guards. 23ee035 writes 1 through
   7b0 → 3b8 → 8f0 (slot +20). The zero at 23ea820 goes via descriptor
   +10 → 7c0 → 3c8 → 900 (slot +30). Prepared +31/+30 go through
   350/362 relative to 2b0, then 850/862 to slot +c0/+d2.
   Thus an unchanged side and reduce-only pair can pass 23e7893.
3. 2c0a383 supplies key, row at +18 and flag at +50. After conversion
   2c26ecd calls 23e7280 with result at 30 and prepared order at 520.
   Follow direct OID, fallback to 23e7547, one matching index entry,
   in-range slot, tag other than 2 and equal 20-byte owner. 23e7638
   advances RSI to slot +20. For prepared kind 2 and clear parent bit,
   nonzero flag jumps through to the clone. With zero flag the table at
   5ec760 accepts tag 0, rewrites 2 to 0 and rejects 1/3/4. A crossing
   Gtc comparison below assumes the nonzero flag.
4. 23e78ea sets clone output to result +8. At 24551cc subtracting
   [RSI base +58] from zero overflows only for 2^63. The absent branch
   sets R15 to that marker. Present copies length and fee together,
   clones length × 32 share bytes or uses pointer 8, and copies 16+4
   recipient bytes. 24552f2 puts the first word at output +58, hence
   stack 30+8+58 = 90. The output starts with the old tag 1.
5. The snapshot precedes reason-2 removal at 2c27564. The overlapping
   moves via 1f0 and 1fe agree on bytes 90..91. Stack 90/a0/b0 become
   4b0/4c0/4d0. After journal consumption, tag 2 (allowed miss at
   23e7862) or marker at 4b0 selects absence at 2c275cc. Tag 3 already
   failed. Otherwise 2322930 clones the vector again into 390, fee
   comes from 4c8 and recipient from 4d0. These reach 90/a8/b0,
   relative +60/+78/+80 to the placement pointer 30. The zero at
   2c277b1 is the separate [priority input](../cancel-expiry/).

## Rust comparison and limits

[Offline results](offline.log) show 42 baseline tests passing.
[Probe](probe.rs) compares full terms, including ordered shares, and
logs user and optional fee for each risk quote. On an Alo rest or Gtc
partial cross, Book::modify_order returns the old terms but supplies
None at matching.rs:985. Both present cases lose terms in both routes
(4/6 differences, exit 101). The same fixtures using public cancel and
insert with the returned terms have 0/6 differences, including the
later maker quote. This is a control. No source change was tested.

The [block handler](../../RE-010-i3929-modify/) landed during review
at `74b29fe0fadc592a441e2e9c6899ee45176bdb8a`. It separately refuses
old.builder.is_some() at modify.rs:154. The helper result does not
establish a block-level fee loss. Next trace admission and persistence
of builder-bearing orders in that caller before changing its refusal.
No spot, trigger, linked-order, other codegen copy, rollback, allocation
failure or end-to-end reachability claim. Assume normal returns and no
aliased writes by helpers. No captured execution, byte masks, equivalence
or gate claim.

## Replay

From root with make fde-index output. GNU binutils 2.42, Python 3.12.3,
stable Cargo and rustc 1.97.1. The first scratch layout linked direct
dependencies only and exited 101 before compilation on missing
node115-decimal96-conversion. The replay links the locked transitive
crates too. It appends the probe only in ignored work/ and checks the
expected failing test and passing control separately.

```sh
p=research/work-items/RE-006-node115-priority-level-and-books/modify-builder
bash "$p/replay.sh" static
bash "$p/replay.sh" rust
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
