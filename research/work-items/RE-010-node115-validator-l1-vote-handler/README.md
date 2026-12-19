# RE-010 #3924 · validator_l1_vote handler 0x2bef7b0 (arm 21): behaviour on vectors and the arm-21 model

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`: the handler that the entry 0x285c300
  calls at 0x285c689 once its own checks pass; timed copy 0x54cbc70 from 0x50a4f80, recording copy 0x54cc2e0 from
  0x50a53b0).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `01757d252f`. Static ELF reads and the offline interpreter `tools/x86_115.py`
  only; the node was not executed.
- Claim status: extents, offsets, constants, jump tables, call contracts, the recording copy's state shift and the
  57-row table are observations from the bytes (interpreted). Reading the callees as "signer lookup", "vote
  tracker" and "apply" is an inference from their arguments and from earlier packets (below); their bodies are not
  run here.
- Scope included: the handler 0x2bef7b0..0x2befe1b and its copies 0x54cbc70..0x54cc2db and 0x54cc2e0..0x54cc94b
  (1,643 B each). Excluded, stubbed by contract and checked for their arguments: the signer lookup 0x3c3d240 (slot
  0x64e4f18), the tracker 0x3691520 (slot 0x64e79a0), the O clone 0x2ce2ce0 (0x566e8e0 in both copies), the apply
  call 0x2913750 (timed 0x50d3f40, recording 0x50d3530) and the drop 0x2ca1930 (0x563cb50). Byte identity is not
  attempted and no byte window is claimed.
- Prior work: [RE-010-node115-validator-l1-vote-behaviour](../RE-010-node115-validator-l1-vote-behaviour/README.md)
  interpreted the entry with this handler stubbed and listed it as the next step.
  [RE-004-quantity-name-dispatch-115](../RE-004-quantity-name-dispatch-115/README.md) models 0x2913750 as a
  seven-arm procedure over an enum word at [rsi]; here rsi is the vote clone. The `+0xd0` signer scan is used by `src/action-dispatch/src/digest_vote.rs`
  (0x3c3a3f0 and 0x3c3d240) and [RE-008-i3928-staking-signer-lookup-115](../RE-008-i3928-staking-signer-lookup-115/README.md).
  None of the three handler bodies had a packet or a model.

## Reproduce

```bash
p=research/work-items/RE-010-node115-validator-l1-vote-handler
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv on all three copies, 8 controls (~1 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test validator_l1_vote_handler_115)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

The FDEs are exact, 362 instructions each. Arguments: rdi is the reply, rsi the exchange state, rdx the user and
rcx the vote the entry built (owned: the handler drops it). Direct calls: O clone, apply and drop (plus
`_Unwind_Resume` on the landing pad). Indirect slots: 0x64e4f18→0x3c3d240, 0x64e79a0→0x3691520, allocator
0x64df480→0x6355830, allocation error 0x64df498→0x141e264, panic 0x64df4c0→0x1680cab (all R_X86_64_RELATIVE)
and memcpy 0x64df508 (an import). `verify.py` checks 16 witness instructions.

The timed copy is the same sequence once call targets and rip displacements are masked. The recording copy also
reads three state fields 0xb70 bytes later: staking +0xd88→+0x18f8 (two instructions), tracker +0x4058→+0x4bc8
and mode byte +0xb9a→+0x170a (two each). The time at +0x60/+0x68 is at the same offset. `verify.py` allows exactly
these six operands to differ, and only by 0xb70.

1. 0x2bef7d7..0x2bef7dd: if the vote's first word is below 0x800000000000000d (the dataful variant O), the handler
   calls the lookup with the staking state (exchange +0xd88) and the user. A set flag byte replaces the user with
   the 20 bytes that follow it (cmovne at 0x2bef802). Every niche word skips the lookup, including the unused O
   niche 0x8000000000000012.
2. Both paths load the tracker (+0x4058), the mode byte (+0xb9a) and the time (u64 +0x60, u32 +0x68), then clone
   the vote through the first jump table (central 0x60a520): D, C, P, G clone the text exactly (capacity = length,
   empty → dangling pointer 1). C keeps the 20-byte address at +0x20, and P and G keep the flag byte at +0x20.
   Q and E are copied with memcpy 0xb0, and O goes through 0x2ce2ce0.
3. 0x2befada: tracker(out, tracker, mode, &time, &voter, clone, staking). The tracker takes ownership of the clone.
   A word other than 0x1a2 is copied to the reply (0x70 bytes). With 0x1a2, a byte other than 1 gives the reply
   0x1a2 with byte 0 and nothing else is written.
4. Byte 1: a second clone (second jump table, 0x60a53c) is passed to apply 0x2913750(out, clone, state). An error
   word is copied to the reply, and 0x1a2 gives the reply 0x1a2 with byte 1 (0x2befd6d).
5. 0x2befdd8: the input vote is dropped exactly once on every path.

[cases.tsv](cases.tsv) has 57 scenarios, and all three copies give the same table:

- 16 vote kinds, each with and without a validator whose signer is the user, and with tracker byte 1 and apply Ok.
  The kinds are D (lengths 0, 5, 20), Q, C (HYPE, A), P (20 with flag 1, 3 with flag 0), G (3 with flag 0, 0
  with flag 1), E, O by the dataful words 0, 3, 0x8000000000000000 and 0x800000000000000c, and O by its niche
  word;
- for D, Q, C, P and O (word 3): a tracker error, tracker bytes 0, 2 and 255, and byte 1 with an apply error.

Only the eight dataful O rows call the lookup. Four of them record under the validator and four under the user;
the lookup output's 20 trailing bytes are garbage when the flag is 0, and they are ignored.

There are 8 corruption controls on the central copy, and each must change the table:

| Control | Rows changed |
| --- | --- |
| jae → jb at 0x2bef7dd (lookup for niche words, not O) | 57 |
| cmovne → cmove at 0x2bef802 | 13 |
| tracker success word 0x1a2 → 0x1a3 | 52 |
| apply only on tracker byte 2 | 42 |
| apply success word 0x1a2 → 0x1a3 | 32 |
| applied reply byte 1 → 0 | 32 |
| C passed to apply as Q (add 2 → 1 at 0x2befd21) | 5 |
| C passed to the tracker as Q (lea 2 → 1 at 0x2befa9b) | 9 |

## Implementation and comparison

`src/action-dispatch` did not model the handler. `src/action-dispatch/src/l1_vote.rs` (MIT) now has two functions.
`voter(word, user, validator_signers)` looks up the signer only for a first word below `NICHE_BASE`, using the
same `+0xd0` validator→signer map as `HandlerContext::validator_signers`. `handle(word, user, signers, &vote,
record, apply)` records a clone under that voter, applies a second clone only on byte 1, and returns `Ok(applied)`
or the first error. The entry turns `Ok(b)` into reply tag 0x0a with byte `b`. Selection arm 21 is unchanged: it
still runs `check_entry` and forwards the borrowed vote, because the dispatcher has no tracker state to call.

`src/action-dispatch/tests/validator_l1_vote_handler_115.rs` (MIT) runs every cases.tsv row through `voter` and
`handle`. The signer map also holds a decoy validator, ordered first, with a different signer. The test checks
four things for each row: the lookup runs only for dataful O words, the recorded voter, whether apply is called
(and that it receives a clone of the input), and the reply. The test passes, and so does the full
`action-dispatch` suite (46 test binaries).

Model controls, each applied alone and then reverted, each fail the test:

| Control | First failing row |
| --- | --- |
| Lookup for every variant | D_len0_signer: validator instead of user |
| Lookup by variant index 5 instead of the word | O_niche_word_signer: validator instead of user |
| No lookup | O_word_0_signer: user instead of validator |
| Apply on any nonzero tracker byte | D_len5_tracker_2: apply called |

## Results and limitations

The table has 57 scenarios on three copies. All 8 binary controls and all 4 model controls are detected. The
handler is now modelled where it had no model. There is no gate change and no new byte-window credit.

Open items:

- The lookup 0x3c3d240 is stubbed. Whether it returns the first matching validator in key order (as `voter` and
  `digest_vote.rs` assume) is not tested here: with one matching validator, a "last match" model also passes.
  RE-008-i3928-staking-signer-lookup-115 leaves the same question open.
- The tracker 0x3691520 (2,964 B) and apply 0x2913750 (2,585 B) are stubbed. When the tracker returns byte 1
  and what apply does per variant are not established here.
- Next question: interpret 0x3c3d240 on a two-validator staking map to settle the first-match order, then the
  tracker 0x3691520 on the same converted votes.
