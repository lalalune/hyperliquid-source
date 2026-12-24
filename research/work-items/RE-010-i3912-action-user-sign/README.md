# RE-010-i3912-action-user-sign

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured binary was never run. Issue #3912 (action-wire part list p03).

Status: **matches outside relocations** for 1 new window, 0x36c5350..0x36c5676 (806 B, 715 B raw-equal, all 714 bytes
outside the 23 relocation fields equal, CFI rows equal, no LSDA). The extent was not registered on origin/main before this
packet. No gate change.

## Observations (offline.log, records.json)
- The function is reached only through the GOT slot 0x64e8ed0. Arguments: rdi = 0x48-byte return slot, rsi = &Action,
  dl = a byte flag (zero-extended before each call), rcx and r8 = two pointer-sized arguments passed through unchanged.
- It computes the Action variant index (tag - 0x86; index 20, the dataful variant, for tags below 0x86) and jumps through
  the 92-entry table at 0x79b290. 71 arms call 0x36aaf10(out, action, flag, rcx, r8) directly and return.
- 21 arms call a per-variant function through a GOT slot with (&tmp, &payload at action+8, flag, rcx, r8). tmp is an
  Option-like value: byte tag at +0, 0x48-byte payload at +8. A nonzero tag copies the payload to the return slot; a zero
  tag falls back to the same 0x36aaf10 call.
- Variant indices with a hook, and the function each GOT slot holds (records.json destinations): 1 0x43d4ed0,
  11 0x4426720, 29 0x44fd670, 34 0x43d65a0, 40 0x44f58e0, 48 0x44fdda0, 49 0x45023b0, 50 0x44f5560, 51 0x442a9b0,
  52 0x3d37d70, 53 0x4439280, 54 0x442adf0, 61 0x44fe3f0, 62 0x44fd230, 63 0x43d0cc0, 69 0x44fe850, 73 0x442d480,
  75 0x442cdc0, 76 0x442dd30, 77 0x442d800, 85 0x443d250.

## Inferences (not proven by this packet)
- In the variant order of src/node115-alt-trading-action-serialize (the order RE-010-i3912-action-onlybytes uses; index 14
  Order, 20 VoteGlobal, 52 MultiSig), the hooked indices are ApproveAgent3, LinkStakingUser, SpotSend, TokenDelegate,
  UsdSend, Withdraw3, GovPropose, GovVote, UsdClassTransfer, MultiSig, ConvertToMultiSigUser, ApproveBuilderFee, CWithdraw,
  CDeposit, CUserModify, SendAsset, UserDexAbstraction, SendToEvmWithData, UserPortfolioMargin, UserSetAbstraction and
  StakingLinkDisableTradingUser. These look like the user-signed (typed-data) actions, and 0x36aaf10 (registered as a
  foundation wallet window) like the L1 action path. The meaning of the flag and of the two pass-through arguments is unknown.

## Build and method
`harness/` (rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, vendored crates from src/ as in
RE-010-i3912-action-onlybytes). Stand-ins, which are not claims about node source:
- `hooks` crate: `trait UserSigned { fn user_sign(&self, bool, &C, &D) -> Option<R> { None } }` with an impl for every
  payload type; the 21 hooked impls call `extern "Rust"` functions user_sign_<index>, so their calls go through the GOT
  as in #115. R = [u64; 9]; C and D are u64 newtypes.
- `l1_sign` is defined (inline(never)) in the same crate as `sign`, which makes its call direct (5 bytes) as in #115.
  Declared as an unresolved extern it is a 6-byte GOT call (807 B in total).
- The match form that reproduces the bytes: every arm is `match x.user_sign(m, c, d) { Some(r) => r, None => l1_sign(a, m, c, d) }`.
  The form `if let Some(r) = match a { .. } { return r } l1_sign(..)` gives 764 B: it stores None in the default arms and
  tests it again (scratch probe, not committed).
- The relocation fields are not linked against #115. check.py checks each one by kind and destination: the jump-table lea
  (table equal as function-relative arm offsets between #115 and the linked candidate), the direct call to 0x36aaf10, and
  21 GOT calls, each inside the arm of the variant index that its user_sign_<index> symbol names.

## Reproduce
`python3 research/work-items/RE-010-i3912-action-user-sign/check.py` (add `--write` to rewrite bodies.bin and records.json).
It needs cargo +1.95.0 offline and creates the symlink /tmp/node115-i3912-action-user-sign to the checkout during the build.
