# RE-008 #3928 · LinkStakingUser decoder result and logical staking state

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db` plus this change.

## Question and change

Can the user bytes survive a decoder failure, and which byte keeps that result
out of the finalize path? The existing dependency-free lib.rs accepts a Mode,
caller, user and std collections. Its adversarial and frozen_state tests start
after mode selection. The new src/node115-link-staking-logical-state/src/decoded.rs
projects an initialized 64-byte helper result into that real apply function.
None represents decoder failure. Some retains the existing ordered writes and
link errors. The new tests/decoded.rs imports the module by path. This leaves
the crate root pinned by RE-010-link-staking-state-115 intact. The adapter is
compiled separately and is not re-exported or wired into a running node.

## Observations

The seed catalogue is empty. The registered timed wrapper already matches
225/232 raw bytes with differences at 71–73 and 203–206 in two call fields.
RE-010-node115-router-request-wrappers covers their placement. The timed
router matches 4118/4297 raw bytes, Action decoder 7881/9014 and struct
helper 5613/6050. No new registration or placement credit is proposed.

Building on link-staking-action-decode-115 and RE-010-link-staking-path-115,
offline.log follows the producer inside 0x2046db0. In the tag 0x14 sequence
arm the third element goes through 0x211f110. Its successful 16+4 bytes
are saved at stack +0x130/+0x140 and stored at result +0x28/+0x38.
For element four, 0x2632a30 on input tag zero returns tag 9 and the byte
at +1. That byte travels through CL and stack +0xf to result +0x3d.
The adjacent +0x3c comes from a separate spill. Lengths three and four
branch to 0x2046ed9, then store 2 at +0x3d. The fourth helper's non-9
edge joins that store via 0x2048060.

After five successful fields, length unequal to five takes 0x20483b6.
On the non-9 return from 0x17fbb40 the two stores at 0x20483fc/401
replace only bytes 0..31 and 0x2048406 sets byte 61 to 2. Thus bytes
40..59 can still contain the prior user. The tag-9 bypass is retained.
At 0x2bd6d80 the comparison at stack +0x5d (result +0x3d) selects
Action word 0xe2 for 2. Otherwise four lanes copy to +8 and word 0x91
is stored. For that word the timed router's signed entry 11 leads to
0x55f9efe and call 0x55f9f10. Wrapper 0x58c07d0 selects the request
guard 0x5611bd0 on zero and the RELATIVE slot resolving to 0x469fe90
otherwise. The join assumes the same successful Action reaches this router.

## Interpretation and limits

The residual key motivates testing a matching pending row. Applying only
the wrapper predicate to the earlier result would finalize it. This is a
counterfactual in our reconstruction. The target has the earlier guard.
User and finalize are inferred roles supported by the descriptor order
and downstream uses. No claim about malformed wire booleans, all helper
returns, admission, persistence, allocator or unwind behavior. Static FDE
and selected branch checks do not prove every path. No target execution.
The optimized adapter reads the same three ranges and calls real apply
through one GOTPCREL relocation. Its own Option ABI differs. Full adapter
hex and relocation are in offline.log. No masks, binary identity or gates.

## Replay from repository root

```sh
p=research/work-items/RE-008-node115-part-staking-10-proof
python3 "$p/verify.py" >work/st10-replay.log
cmp "$p/offline.log" work/st10-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier parses actual .eh_frame, checks selected instructions and
RELA, rejects a one-bit corruption of the signed route cell, builds the
library and adapter with rustc +1.95.0 -O and runs locked offline Cargo
tests with two jobs in debug and release. New checks cover all 20 key
positions, opposite neighboring flag values, ordinary rejection, preserved
pending state on 2 and ordered completion on 1. Removing the guard from
a scratch source copy must fail the pending test. Only project Rust runs.

make doctor passed. make verify first timed out, then verified 39 imports
and failed on the pre-existing RE-008-i3919-order-batch-emulation-115
manifest for src/exchange/src/perp_trade_limits.rs (expected 5cdc9d1c,
actual be244ebe). Validation here is isolated. No hosted PR query or push.
