# RE-010-node115-l1-vote-outcome: what a decided validator vote on an outcome deployment changes

- Component ID: action-dispatch (acceptance issue #3924)
- Target release and full SHA-256: node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `86ce2143e1` of this repository; no reference source used
- Claim status: observation for what the interpreted runs show; inference where marked
- Scope included: the choice `O` of `ValidatorL1VoteAction` from the entry of the apply step to its return, for the
  descriptions of outcomes and questions, the registration of one template and of a group, the sub-deployers of the
  zero user, and the checks before the registration of new tokens; the order of templates in the vote tracker
- Scope excluded: the registrations themselves (`0x2c60f60`, `0x2c5fa80`, `0x2c607e0`), the settlements (kinds 2 and 3)
  and the template instances (kinds 9, 10 and 11)

Question: which reply does each decided outcome vote give, and what does it change?

## Reproduce

    python3 research/work-items/RE-010-node115-l1-vote-outcome/verify.py               # about 5 minutes, 6 processes
    python3 research/work-items/RE-010-node115-l1-vote-outcome/verify.py --no-mutants  # about 1 minute
    (cd src/action-dispatch && cargo test --offline --test l1_vote_outcome_115 --test vote_key_order_115)
    (cd src/hl-node && cargo test --offline --lib l1_votes)

`verify.py` needs only the Python standard library. It reads the pinned ELF and interprets its instructions with
`tools/x86_115.py`; the binary is never executed. `--write` regenerates the tables. [`offline.log`](offline.log) has the
output of these commands.

## Evidence

| | central | timed | recording |
| --- | --- | --- | --- |
| apply step | `0x2913750` | `0x50d3f40` | `0x50d3530` |
| arm of `O`, 8,544 B | `0x2c59960` | `0x55cfe90` | `0x55d1ff0` |
| new outcome with tokens | `0x2c60f60` | `0x55de450` | `0x55dde10` |
| new question with tokens | `0x2c5fa80` | `0x55dc2b0` | `0x55db650` |
| new named outcome with tokens | `0x2c607e0` | `0x55dcf10` | `0x55dd690` |

Observations:

- The apply step calls the arm with a zero address on its stack as the deployer. The arm is the one that the action
  `outcomeDeploy` reaches ([`RE-010-node115-outcome-handlers`](../RE-010-node115-outcome-handlers)).
- State: outcomes at `+0x168` (rows of `0xa0` bytes, description at `+0x58`, id at `+0x98`), questions at `+0x1b0` (`0x78`,
  `+0x18`, `+0x70`), templates by id at `+0x1f8` (`0x98`), venues at `+0x218`, pause byte at `+0x2a8` (only 1 pauses).
- A template is id `+0x00`, name `+0x18`, description `+0x30`, keyword map `+0x48` and role `+0x68`: the names of two sides,
  or the word `1 << 63` for a question, or `(1 << 63) + 1` with the parent's id at `+0x70`.

Replies in the order of the checks (`0x191` carries a text):

| Vote | Checks |
| --- | --- |
| any | paused: `0x193` with byte 7 |
| `changeOutcomeDescription`, `changeQuestionDescription` | no such row: `0xfc` / `0xfd` with the id; over 3,000 bytes: `0x158` |
| `registerTemplate` | id empty or over 91 bytes: "invalid template id"; side over 100: `0x158`, or parent as the id; name over 100, description over 3,000, over 100 keywords: `0x158`; each keyword over 30: `0x158`, empty or with one of `{` <code>&#124;</code> `}` `:`: "invalid template keyword" |
| then `0x448ec10` | id is there: "template already registered"; over 10,000 templates: "limit exceeded"; parent missing: "invalid template id", or not a question: "parent template is not a question template"; side empty or over 91: "invalid template side name"; `{keyword}` in none of name, description and sides: "unused template keyword" |
| `registerTemplateGroup` | none or over 10 named outcomes: `0x158`; each template as above; the first is no question: "template is not a question template"; a named one without it as its parent: "named outcome template does not have the question template as parent"; ids, limit and keywords as above, over all |
| `setSubDeployers` | over 100 rows: `0x158`; else `0xef`, because the zero user has no venue here |
| new outcome, question or named outcome | each name in turn over 100: `0x158`, or with the prefix `template:`: "name cannot start with the template prefix"; over 100 named outcomes: `0x158`; then the registration |

A refused vote changes nothing, also for a group whose last template fails. A side of 92 to 100 bytes passes the first
check and fails the second with another reply.

`0x457d640` orders templates by id, role (sides, question, child), name, description and keyword map. The map
compares as its pairs in key order, whichever form it is stored in.

Tables:

- `cases.jsonl`: 454 states with 568 votes, the replies and the state after. The three copies give the same bytes.
  The runs start from ring, wrapped, and B-tree maps, and `grow` crosses from one form to the other.
- `order.jsonl`: 66 templates, then the result of `0x457d640` for all 4,356 pairs.
- `mutants.tsv`: each conditional jump of 14 functions with the opposite condition.

Every callee is interpreted (91 functions) but for the three registrations, the allocator and the libc memory functions. A
release must name the size of a live allocation, and after each vote the live ones must be those that the state holds.

## Implementation and comparison

- `src/action-dispatch/src/outcome/vote.rs`: `State::apply_vote`. `src/action-dispatch/tests/l1_vote_outcome_115.rs`
  replays both tables with exact equality; three other field orders of a template each differ in more than 100 pairs.
- `src/action-dispatch/src/l1_vote.rs`: `VoteKey::word` gives the kind of an outcome vote. It selects the share of the
  stake that decides ([`RE-010-node115-vote-tracker-record`](../RE-010-node115-vote-tracker-record)): a fifth for
  descriptions, sub-deployers and named outcomes, a twentieth for the rest, against two thirds for the other votes. The
  signed-block tests use stakes of 4%, 15% and 81% to tell the two apart.
- `src/hl-node/src/l1_votes/outcomes.rs`: signed blocks take `O`, count it, keep it in the checkpoint and apply it.
  hl-node has the outcomes only when a state gives them. A block whose vote decides on a registration, settlement or
  template instance is refused, and so is any vote with a question settlement, since the order of its set
  (`0x38ff720`) is not known.

This compares behaviour. No Rust function was compared with the bytes of the node.

## Results and limitations

- `mutants.tsv`: 373 conditional jumps; 270 killed, 98 not reached by these runs (47 of them in the arm `0x2c59960` and
  31 in `0x44c0660`) and 5 survived. Four of those guard the overflow of `length + 9`
  (`0x448ee03`, `0x448ee2a`, `0x44c0704`, `0x44c0780`). The fifth, `0x44c0860`, is not explained.
- Interpreted runs show what these inputs do, not all inputs. The state holds what the arm reads; other fields are zero.
- `limit_*` cases raise the stored length of the template map instead of storing 10,000 templates.
- That #115 reads no template with a repeated keyword is taken from the shared map reader
  (`RE-010-alt-action-deserializers`), not from runs of this packet.
- No progress gate is requested.

The checks inside the three registrations are in
[`RE-010-node115-outcome-registration-checks`](../RE-010-node115-outcome-registration-checks).
