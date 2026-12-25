# RE-010-node115-outcome-registration-checks: what node #115 checks before a vote makes new outcome tokens

- Component ID: action-dispatch (acceptance issue #3924)
- Target release and full SHA-256: node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `86ce2143e1` of this repository; no reference source used
- Claim status: observation for what the interpreted runs show; inference where marked
- Scope included: a decided vote for a standalone outcome, a question with its outcomes, or one more outcome of a question,
  from the vote apply step to the first call of `0x2c5d4b0`, which makes the tokens of one outcome
- Scope excluded: `0x2c5d4b0` and everything after it; the limits of a single deployer, which the zero address of a vote
  passes over

Question: which registrations are refused before a token exists, with which reply, and in which order?

## Reproduce

    python3 research/work-items/RE-010-node115-outcome-registration-checks/verify.py    # about 2 minutes, 6 processes
    (cd src/action-dispatch && cargo test --offline --test l1_vote_registration_115)

`verify.py` needs only the Python standard library. It reads the pinned ELF and interprets its instructions with
`tools/x86_115.py`; the binary is never executed. It uses the harness of
[`RE-010-node115-l1-vote-outcome`](../RE-010-node115-l1-vote-outcome). `--write` regenerates the tables.
[`offline.log`](offline.log) has the output of these commands.

## Evidence

| | central | timed | recording |
| --- | --- | --- | --- |
| standalone outcome | `0x2c60f60` | `0x55de450` | `0x55dde10` |
| question | `0x2c5fa80` | `0x55dc2b0` | `0x55db650` |
| outcome of a question | `0x2c607e0` | `0x55dcf10` | `0x55dd690` |
| makes the tokens | `0x2c5d4b0` | `0x55d8810` | `0x55d7010` |

The checks in their order. With n new outcomes (the fallback of a question is one), `0x191` carries the text:

| Check | Reply | Applies to |
| --- | --- | --- |
| the question exists | `0xfd` with the id | outcome of a question |
| quote token below the token count `+0xb8` | `0xfa` with the token | all |
| next outcome id `+0x238` + n over 1,000,000 | "outcome limit exceeded" | all |
| less than n left of the limit `+0x280` | "active outcome limit exceeded" | all |
| next question id `+0x240`, plus one for a question, over 1,000,000 | "question limit exceeded" | all |
| no question left of the limit `+0x288` | "active question limit exceeded" | question |
| tokens `+0xb8` or spot pairs `+0xa0` + 2n over 99,999 | "limit exceeded" | all |
| 100 named outcomes already | "too many outcomes for question" | outcome of a question |
| the fallback is there, and its two tokens have one pair each with one quote | `0x193` with byte 8 | outcome of a question |
| that quote is the one of the vote | "outcome not compatible with question" | outcome of a question |
| the owner byte of the fallback (`+0x78`) is 0 | 2: `0x193` with byte 8; 1: "incorrect question deployer" | outcome of a question |
| n over what is left today, `+0x260` less `+0x250` | "too many outcomes deployed today" | all |
| name over 100 or description over 3,000 bytes | `0x158` | all |
| name and description of an outcome without a question | "duplicate standalone outcome" | standalone outcome |
| name and description of any question | "duplicate question" | question |
| the texts of the fallback, then of each named outcome | `0x158` | question |
| two of them are the same | "duplicate outcome name and description" | question |
| the fallback or a named outcome of the question has them | "duplicate outcome name and description" | outcome of a question |

- The limit on question ids also refuses a standalone outcome.
- The names of the two sides are not checked, not even for their length (3,001 bytes reach `0x2c5d4b0`).
- A question may have the texts of an outcome that is there, and a standalone outcome those of an outcome of a question.
- The sides of the fallback of a question are "Yes" and "No". An outcome of a question takes over the number at `+0x70` of
  the fallback; the others start with 0. That number is the fee scale of the deployer (inference from the template fields).

`cases.jsonl` has 459 states, each with its vote and reply; the three copies give the same bytes. After a refusal the
state struct and the set of live allocations are those from before; the rows behind its pointers were not compared.

`mutants.tsv` has each conditional jump of 10 functions with the opposite condition: 181 jumps, 145 killed, 34 not reached
by these runs and 2 survived. `0x3c099dd` chooses between two ways to find a row of a map with one entry. `0x2c5fddb` skips the allocation when
an empty text is copied.

## Implementation and comparison

`src/action-dispatch/src/outcome/registration.rs`: `State::check_registration`.
`src/action-dispatch/tests/l1_vote_registration_115.rs` replays the table with exact equality.

This compares behaviour. No Rust function was compared with the bytes of the node.

## Results and limitations

- Interpreted runs show what these inputs do, not all inputs. `pairs_*` and `tokens_*` cases raise the counts without the rows.
- hl-node does not use these checks: it does not have the limits and counters, and refuses the block instead.
- No progress gate is requested.

Next question: what does `0x2c5d4b0` add to the spot tokens, the pairs and the outcome maps?
