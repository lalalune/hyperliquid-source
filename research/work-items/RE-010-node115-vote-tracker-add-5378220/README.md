# RE-010 node 115: vote tracker add for VoteGlobalAction (0x5378220), partial

Status: **unmatched extent-mismatch candidate, no byte credit.** The harness builds a function of 10,305
bytes; the #115 function is 10,297 bytes (0x5378220..0x537aa59). Masked instruction comparison
(offline.log): 2,084 against 2,080 instructions, mnemonic ratio 0.8967, ratio 0.865 with registers,
immediates, stack offsets, RIP displacements and branch targets masked (0.7248 with registers kept).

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

Run: python3 research/work-items/RE-010-node115-vote-tracker-add-5378220/verify.py (add --write to refresh
body.bin and records.json).
