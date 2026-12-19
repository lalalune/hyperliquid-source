RE-004 (issue 3913): referral state serializers (6 windows, 5,216 B relocation-qualified)
=========================================================================================

Status: matches outside relocation fields for six new #115 windows (five distinct bodies, 4,667 B raw-equal).
No gate flip.

Observations (offline.log)
- 0x273a730 (1,091 B) and 0x2739fc0 (1,900 B) serialize the referrer state with rmp-serde: 0x273a730 through
  Serializer<&mut Vec<u8>> (struct-map flag read at +0xb), 0x2739fc0 through an owned Vec<u8> writer with the
  struct-map config (keys always written, buffer writes inlined). The keys are stage and data; the stage values
  are needToTrade, needToCreateCode and ready. The discriminant is a niche in the first word (xor
  0x8000000000000000): 0 is needToTrade with data {required} at +8, 1 is needToCreateCode with no data, any other
  value is ready with data {code (String at +0), nReferrals (u64 at +0x30), referralStates (Vec at +0x18)}.
- 0x2739c90 (806 B) is the referral state entry writer {cumVlm, cumRewardedFeesSinceReferred,
  cumFeesRewardedToReferrer, timeJoined, user, tokenToState}. Its source and harness come unchanged from
  RE-004-i3913-a-referrer-entry (harness/a here), which compared it but did not register it.
- 0x2739840 (1,093 B) is the same entry writer for the owned Vec<u8> struct-map serializer, called from the
  sequence writer 0x21f90a0 that 0x2739fc0 uses for referralStates. It comes from harness/c, where the entry
  Serialize impl has no inline attribute (an ordinary out-of-line monomorphization, as at #115).
- The same builds also reproduce the per-token stats writers {cumVlm, cumRewardedFeesSinceReferred,
  cumFeesRewardedToReferrer} at 0x273b550 (571 B, harness a and b) and 0x273b790 (884 B, harness b). Those two
  windows were registered first (ids node115-fees-i3921-referrer-cum-stats-rmp-*) and are not claimed here.
- 0x24a5a00 and 0x24a5ab0 (163 B each) write one referral quantity as a string (ten decimals, trailing zeros
  removed, -0 written as 0, src/node115-fees/src/referrer_entry.rs). Both rebuilt monomorphizations have the
  same bytes; the writer differs only in the called write_str (0x25e8750 for &mut Vec<u8>, 0x25e8bf0 for the
  owned Vec<u8>, the same two callees used by 0x273a730 and 0x2739fc0). Callers: 0x24a5a00 from 0x273a730 and
  0x25ddab0 (owner not established), 0x24a5ab0 from 0x2739fc0.
- Operands are checked by census.py operand_check (direct calls to FDE starts with equal helper bodies, GOT
  slots, .rodata and .data.rel.ro referents); census.py verify flips a byte in every window.

Build facts (negative.sh, logged)
- harness/b needs codegen-units = 16 written in Cargo.toml. Leaving it unset (rustc's default is also 16)
  gives another unit partition: 0x2739fc0 (and the unclaimed 0x273b790) are no longer reproduced.
- With the variants declared NeedToCreateCode, NeedToTrade, Ready the niche values swap and 0x273a730 and
  0x2739fc0 no longer match.
- harness/c is harness/b without the inline(always) on the entry writer and without the owned_ref wrapper. It
  reproduces all six windows and both stats writers in one build (select.py --alone, logged). With the
  inline(always) put back, the tokenToState helper receives the struct compound by reference instead of the
  serializer pointer and 0x2739840 differs.
- harness/a is the unchanged RE-004-i3913-a-referrer-entry crate (codegen-units unset). Adding the
  ReferrerState entry points to it changes the partition and 0x2739c90 stops matching, so the two crates
  stay separate.

Inferences and unknowns
- The type and field names (ReferrerState, ReadyData, Stats, Amount) are ours; only the wire keys are read
  from the binary. The element type of referralStates and the token map representation are provisional (they
  only change callees here). The JSON writer of the same state (0x273ab80, 1,654 B, PrettyFormatter) is not
  matched: the build gives 1,326 B.

Reproduce from the repository root:
    for h in a b c; do (cd research/work-items/RE-004-node115-fee-referrer-state/harness/$h && \
      CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/../../../../../work/target-fee-referrer-$h RUSTFLAGS="-C save-temps" \
      cargo +1.95.0 build --release --offline --locked); done
    python3 research/work-items/RE-004-node115-fee-referrer-state/select.py --rebuild work/target-fee-referrer-a/release/deps work/target-fee-referrer-b/release/deps \
      work/target-fee-referrer-c/release/deps
    python3 research/work-items/RE-004-node115-fee-referrer-state/select.py --alone work/target-fee-referrer-c/release/deps
    bash research/work-items/RE-004-node115-fee-referrer-state/negative.sh
Replay without a build: python3 research/work-items/RE-004-node115-fee-referrer-state/select.py
Static analysis and compilation only; the captured binary is never run. New code is MIT.
