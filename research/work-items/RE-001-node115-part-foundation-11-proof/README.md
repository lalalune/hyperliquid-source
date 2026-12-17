# RE-001 #3906 foundation 11 — two-word draw across refill

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0c37eee98081b1c3fe9656bb2b119c95d334ada4. MIT Rust changes in
`src/node115-rng-buffer-selection/{src/lib.rs,tests/draw_u64.rs}`.

## Observations

The thread-rng site census identified the sampler. Its caller FDE at
0x1562120 is already registered as node115-fp-sampler-1562120. The assigned
crate exposed only u32 selection. Two calls to begin would advance cursor
63 to 64 before a possible overflow, contrary to the following store order.

* At 0x1562160 the caller reads the cursor at box+0x110. Unsigned below 63
  stores cursor+2 and loads a qword from box+0x10+4*cursor. JAE then JNE
  distinguish equality from larger values without modifying flags.
* At equality 0x1562192 saves a dword at +0x10c in r15d. Both refill paths
  leave the cursor untouched until normal return. At 0x1562224 the caller
  writes 1 and forms (new[0] << 32) | saved. Above 63 the other continuation
  at 0x156224f writes 2 and loads the new first qword. The remainder test
  starting at 0x1562273 lies beyond draw_u64.
* Each slow branch loads the counter at 0x64fff30 and tests remaining at
  +0x158 and the sign of stored epoch minus counter at +0x160. Positive
  remaining and clear sign subtract 256 and call through 0x64e0980 with
  esi=6. Otherwise 0x64e0988 selects 0x5bb9850. Its failure and success
  paths store epoch before checked subtraction (0x5bb98b2 and 0x5bb9990).
  Only success first replaces remaining with base and installs the state.
  Overflow branches to 0x5bb99a0. Neither caller cursor store precedes it.

## Interpretation and limits

draw_u64 shares the existing selection and resume logic. Its closure supplies
the entropy outcome only when requested. The sole path dependency
node115-rng-refill supplies the existing four-block fallback. The std probe
still exercises the u32 interface. The adversarial, fallback, target_emulation,
target_init and target_refill tests remain unchanged. See sibling packets
RE-001-node115-rng-reseed-emulation and RE-001-node115-rng-refill-emulation
for earlier helper and vector evidence. The split comparison uses their
zero-input refill vector v00 and synthetic old words with bit 31 set.

BudgetOverflow models the checked failure before unwind. Synthetic budgets
and oversized cursors test branch behavior without asserting reachability.
No native panic, TLS/Rc, entropy acquisition, CPU dispatch or remainder
implementation here. No new registerable byte window or gate claim.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32, rustc 1.95.0. Replay from repository root with the pinned artifact.

```sh
p=research/work-items/RE-001-node115-part-foundation-11-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

Proof of change: The verifier reads the two pinned pcrel FDE records,
checks contiguous decoding and local jump destinations, resolves RELATIVE
call slots, and rejects a copy with the split immediate changed to 64.
It translates selected operands and v00 to the two Rust test tuples and
runs the crate tests. Three new tests cover 63 buffered pairs, 15 refill
cases and four overflow cases. The comparison is static with manually
interpreted control flow. It does not execute target instructions or prove
a compiler match. Full suite and integration are deferred to the reviewer.

Runtime logs: [offline.log](offline.log) contains raw selected instruction
bytes, disassembly, hashes, resolved calls, comparison values, exact Cargo
command and passing test lines. Default replay checks the log byte for byte.
