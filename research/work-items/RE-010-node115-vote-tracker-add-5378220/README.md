# RE-010 node 115: vote tracker add for VoteGlobalAction (0x5378220), partial

Status: **unmatched extent-mismatch candidate, no byte credit.** The harness builds a function of 10,305
bytes; the #115 function is 10,297 bytes (0x5378220..0x537aa59). Masked instruction comparison
(offline.log): 2,084 against 2,080 instructions, mnemonic ratio 0.8967, ratio 0.865 with registers,
immediates, stack offsets, RIP displacements and branch targets masked (0.7248 with registers kept).

## Correction (2026-12-25)

RE-001-i3914-vote-tracker-add-5378220 corrects two points; the evidence below is kept as it was.

- This harness maps the result to the digest. #115 returns the whole agreed struct: 0x537a97b copies 0x130 bytes
  (digest and both vote maps) to the result pointer.
- The split of the signer slot at byte 20, listed below as unknown, comes out of the generic source that also gives the four
  matched sibling instances. That source is still not a match here (10,452 against 10,297 bytes), and two of the three
  ratios used below are slightly lower for it.

## Owner

Component l1-shared. RE-001-node115-function-owners/owners.tsv.gz row: proved, own-location
l1/src/raw_signature_tracker.rs:231. The only caller is 0x57c8f60, called from 0x54cd440 with the tracker
at Exchange +0x3d40 (RE-001-node115-raw-signature-tracker-owner/links.py, lines in offline.log).

## Observed in #115

- One generic tracker add with add_all and add_one inlined: key K = () (not passed), digest D =
  VoteGlobalAction (240 bytes, by pointer in rdx), signers by pointer in rcx (Option<Digest> tag at +0,
  Option<Address> tag at +0x21), r8 = first-signer quorum (has is an out-of-line call through the GOT),
  r9 = &BTreeSet<Address> (has = contains, inlined, memcmp of 20 bytes through the GOT). No vote value
  argument (V = ()).
- The signer item slot (32 bytes) is kept as two pieces, [0,20) and [20,32); the Address half writes only
  the first piece.

## Harness

harness/ is self-contained (no registry crates): the generic tracker in src/main.rs, VoteGlobalAction and
its comparison in src/action.rs and src/vl1.rs (from RE-001-node115-alt-vote-ordering), a stand-in L1Map
and jemalloc entry points in base/, and base-types/. Build: cargo +1.95.0, release, thin LTO,
overflow checks, CARGO_INCREMENTAL=0. verify.py reads the function from the post-ThinLTO object (-Csave-temps),
so the bytes do not depend on the checkout path.

The known-signer test is written as `match &signer` with qa.has(a.clone()) / qb.has(b.clone()). It replaced an
earlier `match signer.clone()` form in this probe, which built a less similar body; that comparison
is not part of this packet's log.

## Inference and unknowns

- Inferred: in the harness's pre-link IR the 32-byte item alloca is reached only by memcpys that begin at
  offset 0 (32 and 20 bytes), so SROA keeps it whole. #115 splits it at 20, so some access there begins at
  byte 20. The source construct that does this is unknown.
- The remaining differences are stack-slot offsets and
  the item copies above. Not reproduced: the exact frame.

## Signer chain setup (run 50)

Observed in entry.log (python3 entry.py; it only reads the captured binary):

- The first signer's 32-byte payload goes from the signers argument (rcx+1) to a temporary at rsp+0x2b0, is copied
  unconditionally to rsp+0x510, and only then reaches the chain's first state at rsp+0x230.
- The second signer's 20-byte payload (rcx+0x22) is written to the same rsp+0x2b0 temporary and then copied to the
  chain's second state at rsp+0x1f0.
- The item returned by Chain::next keeps its tag in its own byte (rsp+6) and its payload in two slots: bytes
  [0,20) at rsp+0x150 and [20,32) at rsp+0x140. The first-signer path writes both slots from rsp+0x230. The
  second-signer path writes only the 20-byte slot. The voter copy at rsp+0x1cf/0x1d0 is rebuilt from both slots.

The harness instead uses separate temporaries (first signer rsp+0x1c0 to rsp+0x380, second rsp+0x3e0 to rsp+0x320)
and copies the item as one 32-byte block.

Inference, not proved: in #115's IR one stack temporary holds both map results, so the first value has to be
copied away before the second is written. The source construct that produces this is unknown.

Negative results (variants.log, python3 variants.py): ten rewrites of Signers::all, including let-bound and
tuple-bound takes, closures, iter::chain, IntoIterator::into_iter, a two-slot array, and all(self) by value. They
build 10,274 to 10,321 bytes. None reproduces the shared temporary, and none raises the register-masked ratio
above the harness's 0.865 (the best ones give the identical 0.865).

Run: python3 research/work-items/RE-010-node115-vote-tracker-add-5378220/verify.py (add --write to refresh
body.bin and records.json).
