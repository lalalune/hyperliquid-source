# RE-008 #3928 · A validator votes on an L1 action

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives `0x3691520`, the vote step of the validator L1 vote tracker, which had no
comparison window? The owner is decided in the
[staking inventory](../RE-001-node115-staking-binary-inventory/).

| FDE | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---:|---:|---:|---:|
| `0x3691520..0x36920b4` | 2,964 | 2,805 | 176 (44 fields) | 0 of 2,788 |

The exception table (109 bytes) is equal. The unwind record differs only in the number of `nop` bytes at its end
(verdict `padding`).

## Findings

- A vote is refused with status 0x98 if the staking state is not open and the validator is not in its active set, if the
  tracker is off, if the signer of the validator is not among the active signers (new vote), or if the validator is not
  among the weights of the vote (known vote). It is refused with status 0x38 if the validator has signed 1,000 votes.
- A new vote expires after 604,800 seconds. The share it needs depends on the action: 2/3, 0.2 or 0.05.
- What decides the bytes, each found by a build without it:
  - `contains_key` of the map has no `#[inline]`. The tree search `0x35be880` is then one call deeper than ThinLTO imports,
    and stays a call without any option.
  - The two maps have different value types and the same key type.
  - The check of the signer is a closure over the active signers.
  - The search of the compact rows takes the active signers by exclusive reference. The node reads the tag of this map
    again on the error path, so its compiler assumed that the search may write to the map. With a shared reference the tag
    stays in a register and the function has 2,985 bytes.

## Harness

A cargo program with chrono 0.4.38, ThinLTO, 16 codegen units and overflow checks. No LLVM options. 8, 10, 12 and 32 units
also give the equal function, 1 to 6 units do not. `action.rs` follows the action type of
`src/node115-alt-trading-action-serialize`, without serde.

## Operands

[census.json](census.json) lists all 44 with their destination in the node, and what our program has there.

- Equal outside their own fields: `0x35be880`, `0x4553fd0`, `0x3f1a7c0`, `0x36cf7f0`. All texts and numbers are equal.
- One call differs in form. The node calls the search `0x4553fd0` directly. Ours calls `position`, whose five bytes jump
  to the equal search. So the way in which the node loses the shared reference is not explained.
- `0x3f0ed80`, `0x3f0e380`, `0x3f0e460`, `0x3cc87b0`, `0x4224b30`, `0x3c3f5a0`, `0x4224130` and `0x15ed960` are stand-ins here:
  only their signatures count. `0x37cb3c0`, `0x36dfda0`, `0x392cc20`, `0x3f1a030` and `0x36de560` are compiled here from other
  types or in another form and differ. Each of these destinations has a window of its own in the registry.
- Three operands name records with pointers (panic locations and a vtable); they are listed and not compared.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu. The behaviour tests run with
  simple bodies for the external functions. They cover each refusal, both forms of the maps, a new and a known vote, the
  expiry and its upper end, and the limit of 1,000.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window. After: equal length and
  no difference outside relocation fields. Each single-bit change outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node was not run.

```sh
python3 -B research/work-items/RE-001-node115-staking-l1-vote/verify.py
python3 -B tools/run_tests.py --only tests/test_staking_l1_vote_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json` to be reproduced.

## Limits

- Names and field meanings are inferred. Equal code does not prove the original source text.
- The status tags were read from the node. The variants below 16 are stand-ins that give the drop function its arms.
- The fields are not filled in the stored body. No gate changes.
