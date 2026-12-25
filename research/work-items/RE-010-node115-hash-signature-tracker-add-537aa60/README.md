# RE-010 #3914: hash signature tracker add 0x537aa60, partial (narrows, no match)

Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and compilation only; neither
the node nor the probe is executed. Component: l1-shared (Location l1/src/raw_signature_tracker.rs:231, see
RE-001-signature-tracker-add-5afa7f0 for the caller 0x5afa7f0 in l1/src/abci/hash_signature_tracker.rs).
No window is registered by this packet.

## Result

| Function | Target | Probe | Instructions equal (addresses masked) |
| --- | ---: | ---: | ---: |
| 0x537aa60 add, Tracker<u64, Digest, Digest, Address, Sig, Share> | 3,591 B, 727 | 3,552 B, 715 | 615 |
| 0x368d380 add (bridge deposits, same Signers<Digest, Address>) | 3,933 B, 787 | 3,859 B, 770 | 597 |
| 0x368acd0, 0x368b9d0, 0x368e2e0 (matched by RE-011) | | | all equal, unchanged |

These are the numbers of the committed probe form (kept). The form tvar of Signers::all (below) gives 0x537aa60
3,568 B, 719 instructions, 621 equal, but changes the three RE-011 instances (650, 645 and 643 equal).

All numbers are in offline.log (compare.py). They count equal instructions after masking addresses; they are not a
byte comparison. 0x537b870 is the twin of 0x537aa60 (it differs by one callee, see RE-001-signature-tracker-add-5afa7f0)
and is not compared here.

## Observations (from the target)

- Arguments: rdi sret (96-byte Option<(Votes, Digest)>), rsi tracker, rdx u64 key, rcx digest pointer, r8 signers
  pointer (Option<Digest> tag +0 payload +1, Option<Address> tag +0x21 payload +0x22), r9 value; on the stack the
  digest-kind quorum object and a pointer to the address set.
- The digest-kind membership test is an indirect call through GOT slot 0x64e6ac0 (R_X86_64_RELATIVE 0x37141b0, a
  staking snapshot lookup that reads the epoch at +0x58 of the object). It takes (object, pointer to a digest copy).
- Votes::quorum 0x5373810 is called twice with the object pointer itself in rsi (not values loaded from it).
- The call lists of the target and of the probe (offline.log) have the same callees in the same order.

## What the probe changes against RE-011

- A Store type for the digest-kind quorum whose has() and reached() call inline(never) functions of the base
  crate. A local reached() lets argument promotion pass loaded words to quorum instead of the pointer.
- Signers::all chains first.take().map(First).into_iter() with second.take().map(Second).into_iter(); the explicit
  second into_iter() raises 0x537aa60 from 543 to 615 equal instructions and leaves the three matched instances equal.

## The matched packets disagree on Signers::all

compare.py also builds the probe of RE-010-node115-signature-tracker-pair-add (0x368eeb0, Signers<Address, Address>)
with each form. That instance is equal only with its own form tvar (one variable t reused for both halves: 625/625
instructions); every chain written in one expression, as RE-011 uses, gives 539. RE-011's three instances have an
uninhabited second kind (NoVoter) and are equal only with the one-expression chain. So no single form of Signers::all
tried here fits all four matched instances. For the two-kind trackers (0x537aa60, 0x368d380, 0x368eeb0) tvar is
the better model: it is the form proved by the pair-add match and it is the best one for 0x537aa60. The NoVoter
instances may come from another Set implementation; that is an inference, not tested.

## Remaining difference (localized, not solved)

The target copies the first option's digest payload through one more stack slot before it reads the second option,
reuses that slot for the 20-byte address payload, and keeps the current signer split at 20 bytes (16+4 and 8+4 byte
moves). With kept the probe keeps both payload slots live together and moves the signer as 32 bytes; 0x368d380 shows
the same pattern. tvar reproduces the slot reuse and the first copies, but then copies all 32 bytes of t (with the
stale digest tail) into the second half where the target copies 20. tv5 to tv7 (other ways to assign t the second
time) do not remove that copy. Variants tried and worse (offline.log): array plus flatten, into_iter().map on either or both halves.
An unscripted trial (not evidence, recorded so it is not repeated): lowering the post-ThinLTO IR with the toolchain
llc (-O3, pic, trap-unreachable, no-trap-after-noreturn) gave the cargo body size, and moving only the first copy and
its lifetime markers in that IR made the body less similar, so the slot order alone does not explain the difference.

## Replay

    python3 research/work-items/RE-010-node115-hash-signature-tracker-add-537aa60/compare.py OUT kept orig arr iterchain mixed mapinto lets2 tvar tv5 tv6 tv7 kept-md tvar-md

Needs rustc 1.95.0, objdump and nm. OUT must be a scratch directory.
