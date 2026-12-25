# RE-015 #3921 · validatorL1Votes rows that vote on an outcome deploy operation (`O`)

- Component ID: info-api (issue #3921, reply selector arm 33 `validatorL1Votes`).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source / reference: the machine, allocator, payload builders and reply plumbing of
  [RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md) (imported by
  `replay.py`, not changed); `tools/x86_115.py`. Static ELF reads and offline interpretation
  only; the node was not executed.
- Reference commit: origin/main `9299d8f56f`, template kinds added on `5057682f20`; Python 3.12.3 with capstone, rustc/cargo 1.95.0.
- Claim status:
  - **Observations**: the call at `0x2ee3588`, the 13 entries of the table at `0x643d60`, the
    key texts, the field offsets the builders use (each one read by the #115 writers and freed at
    its size by the #115 drop), the 30 bodies of [vectors.tsv](vectors.tsv) and the byte-patch
    controls.
  - **Inferences**: the variant and field names come from the key texts the node writes;
    the Rust type names (`OutcomeDeployVote`, `OutcomeArgsVote`, ...) follow
    `src/node115-alt-trading-action-serialize/src/outcome.rs` and are not in the binary.
  - **Not derived**: the order the node keeps inside the
    settlement set (compare `0x38ff720`, not interpreted).
- Scope: arm 33 of `0x2f00c30` with `O` actions: action writer `0x2ee2f60` entry 5, the operation
  writer `0x2f10d70` (FDE `0x2f10d70..0x2f122a6`, 5,430 B) and its callees `0x2f12880`
  (`OutcomeArgs`), `0x2f10ab0` (`OutcomeSettlement`), `0x2ec5df0`, `0x2ec93e0`, `0x2ec8240`,
  `0x2ec4780`, `0x2eae2d0` / `0x2f15640` (sub-deployer inputs), `0x2f10c20` (template), `0x2f122b0`
  (role), `0x2f12730` / `0x2f129d0` (instances), `0x2eed990` / `0x2eed8b0` (keyword maps), plus the selector's payload drop
  through the row destructor `0x2ee8d20`. No byte window is claimed; no gate changes.

## Reproduce

```bash
p=research/work-items/RE-015-i3921-validator-l1-vote-outcome-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" > /dev/null   # rewrites vectors.tsv; stdout = observations.txt (~15 s)
python3 -B "$p/verify.py"               # replay + info-api test validator_l1_vote_outcome_115
bash "$p/controls.sh"                   # 10 source faults, each must fail the test
```

Python 3.12.3 with capstone, rustc/cargo 1.95.0 (`--offline --locked`).

## Evidence

**Dispatch.** The `O` arm of `0x2ee2f60` writes `"O":` and calls `0x2f10d70` at `0x2ee3588`
with the action (0xb0 B, row +0x20). `0x2f10d70` takes kind = `word ^ i64::MIN` for a negative
first word, else 8 (`cmovs` at `0x2f10d96`), and jumps through the table at `0x643d60`; every
entry lands inside the FDE. Each arm writes `{"<name>":` and its payload, then `}`, so the body is
`{"O":{"<operation>":<payload>}}`.

**Layouts built here** (offsets in the 0xb0-byte action; Strings are `{cap, ptr, len}`):

| Kind | Key | Payload, in the order the node writes it |
| --- | --- | --- |
| 0 | `registerTokensAndStandaloneOutcome` | args at +8 (writer `0x2f12880`): `quoteToken` u64 +0x60, `nameAndDescription` Strings +0x00/+0x18, `sideNames` Strings +0x30/+0x48 |
| 1 | `registerTokensAndQuestion` | `quoteToken` +0x80, `questionNameAndDescription` +8/+0x20, `fallbackNameAndDescription` +0x38/+0x50, `namedOutcomes` Vec +0x68 of 0x30-byte (String, String) rows |
| 2 | `settleOutcome` | settlement at +8 (writer `0x2f10ab0`): `outcome` u64 +0x90, `settleFraction` String +0x00, `details` +0x18, `nameAndDescription` +0x30/+0x48, `sideNames` +0x60/+0x78 |
| 3 | `settleQuestion2` | `question` +0x38, `outcomeSettlements` B-tree set +0x40 `{root, height, len}`, `nameAndDescription` +8/+0x20 |
| 4 | `changeOutcomeDescription` | `outcome` +0x20, `description` String +8 |
| 5 | `registerAndAssociateNamedOutcome` | `question` +0x70, `args` at +8 (as kind 0) |
| 6 | `changeQuestionDescription` | `question` +0x20, `description` String +8 |
| 7 | `registerTemplate` | template at +8 |
| 8 | `registerTemplateGroup` | `questionTemplate` +0, `namedOutcomeTemplates` Vec +0x98 of 0x98-byte templates |
| 9 | `registerStandaloneOutcomeFromTemplate` | priced instance at +8 |
| 10 | `registerQuestionFromTemplate` | `questionTemplateInstance` priced +8, `namedOutcomeTemplateInstances` Vec +0x58 of 0x38-byte instances |
| 11 | `registerAndAssociateNamedOutcomeFromTemplate` | `question` +0x40, `namedOutcomeTemplateInstance` +8 |
| 12 | `setSubDeployers` | Vec +8 of 0x16-byte inputs (align 1): `allowed` +0, variant +1, user +2; written `{"variant":..,"user":..,"allowed":..}` |

Tuples and `sideNames` are written as two-string arrays; numbers as unsigned decimals
(`18446744073709551615` included); `settleFraction` is the stored text, quoted. The sub-deployer
variant bytes 0..4 are written `registerAndAssociateNamedOutcomeFromTemplate`,
`registerQuestionFromTemplate`, `registerStandaloneOutcomeFromTemplate`, `settleOutcome`,
`settleQuestion`. The settlement set node is 0x698 B as a leaf (0x98-byte keys from +8,
parent_idx +0x690, len +0x692) and 0x6f8 B as an internal node; the drop frees both at those
sizes (a 13-settlement set with an internal root is in the cases), and every String, Vec and node
the builders made is freed at its size, so the layouts are also checked by the node's own drop.

**Template kinds.** Kind 8 has no tag word: the first word is the question template's `id` capacity.

| Struct | Fields, in the order the node writes them |
| --- | --- |
| template, 0x98 B, `0x2f10c20` | `id` +0x00, `role` +0x68, `nameAndDescription` +0x18/+0x30, `keywordToHint` +0x48 |
| priced instance, 0x50 B, `0x2f12730` | `id` +0x00, `keywordToValue` +0x30, `deployerFeeScale` String +0x18 |
| instance, 0x38 B, `0x2f129d0` | `id` +0x00, `keywordToValue` +0x18 |

`role` takes the three forms of the `outcomeTemplates` reply (two side names, `"question"`, parent).
Unlike that reply, a voted template writes name and description as one pair and names the hint
field `keywordToHint`. Both maps are written as arrays of pairs, in container order: a B-tree
(first word `1 << 63`) in key order, a ring from its head. `keywordToValue` uses 0x30-byte ring rows
and 0x220-byte leaves with values from +0x110. `deployerFeeScale` is the stored text, quoted.

**Cases** ([vectors.tsv](vectors.tsv)): 30 replies, 35 `O` rows over the 13 kinds, with empty
and maximal numbers, empty strings and vectors, the escape string of the imported packet, a NUL
byte, sets of 0, 1, 2 and 13 settlements, all five sub-deployer variants, and one reply that mixes
`O` rows with `D` and `P` rows. The 12 template replies add
all seven hints, the three roles, wrapped and empty rings, trees of 0, 2 and 13 keys, and empty and
three- or four-element vectors. All 30 bodies come out with status 200; the first 18 are unchanged.
One input was lengthened: a 256-byte body fills its buffer exactly, and `Bytes` then has no shared
header, a form the imported harness does not accept.

**Binary controls** (each changes replies; [observations.txt](observations.txt)):

| Control | Replies changed |
| --- | ---: |
| kind table entry 4 takes entry 6's offset (`0x643d70`) | 3/30 |
| key `settleFraction` s -> x (`0x643e73`) | 5/30 |
| key `sideNames` s -> x (`0x643e9a`) | 11/30 |
| `changeOutcomeDescription` number +0x20 -> +0x28 (`0x2f10ff3`) | 3/30 |
| `OutcomeArgs` quoteToken +0x60 -> +0x68 (`0x2f128ba`) | 3/30 |
| settlement outcome +0x90 -> +0x88 (`0x2f10aea`) | 5/30 |
| key `keywordToHint` k -> x (`0x643eb7`) | 6/30 |
| key `keywordToValue` k -> x (`0x644074`) | 6/30 |
| template text pair +0x18 -> +0x30 (`0x2f10cb1`) | 6/30 |
| priced `deployerFeeScale` +0x18 -> +0x00 (`0x2f127b9`) | 3/30 |
| kind 11 `question` +0x40 -> +0x38 (`0x2f10ed8`) | 2/30 |
| template row stride 0x98 -> 0 (`0x2eb8259`) | 1/30 |
| instance row stride 0x38 -> 0 (`0x2ead716`) | 1/30 |

## Implementation and comparison

`src/info-api/src/response/extended.rs` (MIT): `ValidatorL1VoteAction` gains
`OutcomeDeploy(OutcomeDeployVote)`, written as `{"O":..}`; `OutcomeDeployVote` (the 13
kinds), `OutcomeArgsVote`, `OutcomeSettlementVote`, `SubDeployerVote`, `TemplateVote`,
`TemplateInstanceVote` and `PricedTemplateInstanceVote`. The template role and hints reuse the
`outcomeTemplates` types. The variant byte reuses
main's `OutcomeSubDeployerVariant` (tags 0..4 of `0x2eded10`): the inputs written here take the
same five names in the same order. `outcome_settlements` is a `Vec` in the set's iteration order, because the
node writes the set as it iterates and its compare is not interpreted here. info-api keeps its
own types rather than reusing `action-dispatch::l1_vote::OutcomeKey`: info-api depends on five
small crates, while action-dispatch pulls clearinghouse, bridge, staking, rust_decimal and
serde_json, and `OutcomeKey` carries comparison keys (`VoteText`, opaque `TemplateKey`), not the
reply's text fields.

`src/info-api/tests/validator_l1_vote_outcome_115.rs` rebuilds every row of vectors.tsv and
requires `validator_l1_votes_json` to equal the node body (30/30), that all 13 kinds occur,
and that reversing the stored settlements changes the body. Source faults (`controls.sh`), each
rejected: no `{"O":..}` wrapper, numbers quoted, `allowed` as 0/1, last sub-deployer name
`settleQuestion2`, settlements reversed, `details` before `settleFraction`, template role after the
text pair, hint dropped, fee scale unquoted, instance values sorted.

## Results and limitations

- 30 node bodies with `O` rows of all 13 kinds equal info-api byte for byte; 13/13 binary
  and 10/10 source controls detected. Before this change info-api could not express an `O` row.
- Not covered: which settlements the node's set would hold in which order; the state query
  that produces the rows. No gate change; `identity` stays false.

Next question: the state query that builds the `validatorL1Votes` rows, and the order `0x38ff720` gives
the settlement set.
