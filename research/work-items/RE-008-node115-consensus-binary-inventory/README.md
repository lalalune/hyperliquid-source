# RE-008 #3926: function list of consensus, decided from the binary, and what its identity gate still misses

- Component: `consensus` (part of #3926). No gate change, no window move, no new match.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The binary is read as data and never run.
- Question: which functions make up consensus if the list does not come from the registry, and what do they miss against the identity bar?
- It replaces the list of [RE-008-node115-consensus-owned-inventory](../RE-008-node115-consensus-owned-inventory/README.md) (816 counted), which started from the registry.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **451** | **458,961** |
| strong: a type, key set or source line of the function shows it | 93 | 204,536 |
| probable | 51 | 107,831 |
| weak: nothing in the body shows the owner, they stay as on main ([weak.tsv](weak.tsv)) | 307 | 146,594 |
| Registered under consensus on main, without a dependency tag | 747 | 365,182 |

| State | Functions |
| --- | ---: |
| raw-equal | 407 |
| equal outside relocation fields (`0x5b7bc60`, 24 fields) | 1 |
| no registered match ([open.tsv](open.tsv)), 195,292 bytes | 43 |

Two of the 43, `0x25ed1c0` and `0x25eeb10`, have a raw-equal body in [RE-008-node115-m-consensus-a](../RE-008-node115-m-consensus-a/README.md). The merge
`2064671eeb` left its shard, and others of `research/work-items/`, out of `research/byte-windows.json` although both parents list it, so main has no window for them now.
Once the shard is listed again they are raw-equal and 41 functions remain. One of these, `0x25fbb90` (10,646 B, ConsensusError encoder), has a source of another extent; the others have no window. `0x2e08b90`, `0x595ec00`, `0x5a72580`,
`0x5a72eb0` and `0x5a7e360` come from the published rulings on open leads; `0x2317b10`, `0x4faffd0`, `0x514ef40`, `0x57d4af0` and `0x5ba6950` are found here.

Why 747 became 408: the ownership rules give 292 drop-glue functions to foundation/rust-core (R2) and 54 more to other components. [moves.tsv](moves.tsv) has every
row with rule, strength and evidence: 346 out, 7 in, and the 43 open functions have no owner on main. None is made here. 3 of them (`peer`) touch action-wire and wait for its session.
128 windows with a dependency tag are registered under consensus and not counted. The list also drops the notion that a caller proves an owner.

## What the gate still misses

| Point of the bar | Checked | Open | Rows |
| --- | --- | ---: | --- |
| 1, 2. window for every function, raw-equal | 451 functions | 43 without a registered match, 1 equal outside relocations | [open.tsv](open.tsv) |
| 3. relocation fields | 5,790 recorded fields of 408 windows: each on an operand that fits its type, each destination exists in #115 | 24 fields left, all in `0x5b7bc60`, all destinations known | |
| 3. compiled body behind the placed one | 408 windows | 3 keep only the final body: `0x2738a80` `0x2caccd0` `0x2cacbe0` | |
| 4. call, jump and GOT destinations | 1,468 functions called or jumped to | 43 without a window (31 are own open functions, 12 are not; one of the 12, `0x5a8cdb0`, by the lost shards) and 1 unmatched (`0x581aab0`) | [calls.tsv](calls.tsv) |
| 5. data destinations | 1,047 addresses | 433 without a data window: `.rodata` 384, `.data.rel.ro` 45, `.data` 4 | [data.tsv](data.tsv) |
| 6. unwind and LSDA records | 451 functions | 125: 124 never compared (42 belong to functions without a registered match), 1 differs in padding | [unwind-open.tsv](unwind-open.tsv) |
| 7. content of operands | 1,586 data operands in 234 windows | 1,404 never compared, 2 with another path or line, in 210 windows; 24 windows have every operand equal, 174 have no data operand | [operands.tsv](operands.tsv) |
| 7. bodies carried over from another window | 43 | 23 without a witness besides the shape | [reuse.tsv](reuse.tsv) |

387 of the called functions are equal outside relocation fields only; all are code with a dependency tag. `unwind.tsv` counts the committed ledgers only (277 equal);
`unwind-open.tsv` also counts the data windows over `.eh_frame` and `.gcc_except_table` (326 equal).

The two operands with another line: `0x5265790`+1912 (serde_json/src/read.rs 597:9 compiled, 570:9 in #115) and `0x5a72360`+521 (base/src/l1_map.rs:190:27 compiled,
base/src/l1_map/entry.rs:64:17 in #115). Of the 23 reused bodies, 12 have a text or a constant that differs. Two of them, `0x269f210` and `0x5380120`, carry the body compiled for
`Token` where #115 names `Cloid`; `0x4301aa0` carries `Validator` where #115 has `User`.

## Undecided

- 49 functions without a window are looked at, undecided and not counted; `summary.json` lists them. The newer lists of node-runtime and foundation count 14 of them.
  10 (19,913 B) are reached from consensus alone, which is a lead and no proof: `0x28ad910` (2,374 B) `0x28b1ab0` `0x2cc00c0` step a vote tracker, `0x38d8980` signs an action
  with the wallet, `0x5a96140` polls a tokio task; `0x236f6f0` `0x2a54c40` `0x4d1c300` `0x4d5b660` `0x58cfdd0` name nothing. `0x28ad910` has a compared body registered to l1-shared in a
  shard that the same merge dropped.
- Five counted functions are in another list as well, there without evidence of their own: `0x27860c0` `0x2786e90` `0x4faed00` (abci), `0x5a72a20` `0x5a72c10` (node-runtime). Here the field names of
  RpcRequest, HorizonStatus and HeartbeatJailingConfig decide them.
- The 22 functions of [decisions.tsv](decisions.tsv) were decided by reading. Those with the reason "closure body" rest on the function that inlines or calls them and on the consensus functions they call. They are probable, not strong.
- `0x2ed6430` (expireTime, action, votes, quorumReached) and `0x4d6d5c0` (signed_action_bundles, parent_round) stay weak; the first may be info-api.
- Hardfork follows the published split (node-runtime). The type rule T3 says l1-shared; [rules.md](../RE-001-node115-ownership-rules/rules.md) leaves that open.

## How a function is decided

`features.py`, `rules.py` and `bodykeys.py` are the files of the [staking inventory](../RE-001-node115-staking-binary-inventory/README.md), unchanged; `scan.py` differs only in the place of its cache, and `inventory.py`,
`measure.py` and `checks.py` are adapted. They decode all 135,313 functions of the frame table and do not read the registry to find candidates.

1. decisions.tsv, if the call graph shows what the row states.
2. consensus (R1, R5a) if the derive texts name only types of [spec.py](spec.py), if all source lines that stay at home are in node/src/consensus/, or if the function uses the field or variant names of one type together.
   A line that travels (travelling-lines.tsv of the rules) proves nothing; if a source file of the function also occurs with lines of other components, the row is probable.
3. A type of another component (`OTHERS` in spec.py, with the step T3 or T4), then the strong and probable answers of [effects.tsv](../RE-001-node115-ownership-rules/effects.tsv).
   [differences.tsv](differences.tsv) is empty: no strong or probable answer there is contradicted.
4. Otherwise a function stays as on main, weak (R7), or is undecided.

## Limits

- 307 of the 451 rest on the registry alone. A later proof can move them.
- "Not recorded" means that no packet kept the compiled content of the operand; nothing was compiled again here. It is open, not a pass.
- Point 3 checks type, operand and that #115 has a proper destination there. It does not compare the names of the callees with the compiled symbol.
- 557 calls and jumps through a register or a table have no static target. Only objects that code refers to directly are counted, not what their pointers lead to.
- The scan result was taken from the run of the staking inventory (same code, same binary) and checked by a second frame reader and a second decode; it was not decoded from scratch once more.
- operands.tsv and reuse.tsv were made with the scripts of [RE-001-node115-five-operand-audit](../RE-001-node115-five-operand-audit/README.md), with this list as their windows. `gate.py --check` finds the operands again and
  recounts; it does not judge the contents again.
- Owner, state and data windows are those of main at `50192f0957` (2026-12-26).

## Reproduce

Python 3.12 with capstone. The first run decodes the binary (about two minutes) into `work/consensus-binary-inventory/`.

```
python3 research/work-items/RE-008-node115-consensus-binary-inventory/inventory.py --check
python3 research/work-items/RE-008-node115-consensus-binary-inventory/measure.py --check
python3 research/work-items/RE-008-node115-consensus-binary-inventory/gate.py --check
python3 tools/run_tests.py --only tests/test_consensus_binary_inventory_115.py
```

[offline.log](offline.log) is the output of the three checks.
