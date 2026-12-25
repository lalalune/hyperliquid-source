# RE-010 #3912: which compiled function stands behind 44 reused action-wire bodies (half b)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

A raw-equal body does not say which type a function was compiled for: code for two types can have the same bytes outside its relocation
fields, and those are read from #115. 44 action-wire rows carried a body that was compiled for the function at another window (`source`),
while #115 has another callee or text there. **Question:** is it the instance that #115 has at that address?

Decided from what #115 itself has at the operands of the two places (`Pairs.differ`: callees, texts, constants, tables, panic Locations,
followed through functions of equal code) and from the function compiled here for the right type. The method and most of the code are those of
RE-011-i3917-bridge-compiled-instances.

## Result (`decisions.tsv`, `reused.tsv`, `instances.json`)

| Decision | Rows | confirmed | callee confirmed | read from #115 only |
|---|---:|---:|---:|---:|
| wrong instance | 10 | 10 | 0 | 0 |
| right type | 34 | 19 | 3 | 12 |

- **confirmed:** the function compiled for the type equals #115 at an operand where the old body does not (or, for a right type, where the
  source window has something else).
- **callee confirmed:** #115 calls there a compiled form of the right callee, but not the one that the compiled parent calls. For 0x277eab0
  and 0x3f3a380 the parent itself was not compiled, only the callee (the drop of `OutcomeDeployOperation`).
- **read from #115 only:** nothing compiled here decides it. The reason is in the column `why`.

### Wrong instance: 10 rows, 4,620 bytes

| Windows | Body was compiled for | #115 has | Places |
|---|---|---|---|
| 0x2747e20 0x3bdf780 0x4d6bb50 | `Tif` | `OutcomeSubDeployerActionVariant`, reader of the variant from buffered content | the names compared below +22 |
| 0x3b54110 0x57a3870 | `UnvalidatedKeywordToHint` | `UnvalidatedKeywordToValue`, reader for rmp_serde errors | the pair reader at +68 |
| 0x3b54280 | `UnvalidatedKeywordToHint` | `UnvalidatedKeywordToValue`, reader for serde_json errors | the pair reader at +85 |
| 0x421ab40 0x4d7e460 | `DecimalString` | `PerpCoin`, reader for rmp_serde | the text at +202 |
| 0x59331a0 | `Window` (keys n, m) | `SubBuilder` (keys b, s), compact JSON | +62 +77 +96 +114 |
| 0x5933950 | a record with the keys u, n | `SubBuilder` (keys b, s), rmp_serde | the keys at +119 +216 |

Only the first three rows also had the wrong name. For the other seven the label was already right: the archive of
RE-010-alt-action-deserializers and -serializers keeps one copy of equal bodies, so the stored bytes were first those of another type. For
0x5933950 the old record was not compiled again here; its place is compared with the source window in #115.

### New bodies

19 rows, 12,116 bytes, now carry the body compiled here for the right type (`placed.bin`, `rows.json`): the ten above and nine rows of the right
type whose old body or label named no concrete type. The old row is whole in `prior_candidate`; owner and tag are unchanged. All
346 relocation fields are read from #115. The compiled operand is equal for 245, equal by name only for 46, a function with another compiled
body for 54, and one Location has another folder.

37 of the 44 windows have a compiled function here; its unwind record (range, frame program, exception table) equals #115 in all 37, the 19 new bodies included.

## Open

- No compiled function here: 0x2415210 0x277eab0 0x2940140 0x3f3a380 0x44983a0 0x46b1970 0x46d3550. For 0x2415210, 0x2940140 and 0x46d3550 the
  row already carries a body compiled with the texts that #115 has.
- 0x3b53e40 0x3b53c90 0x57a3650 (`UnvalidatedKeywordToHint`): the reader below has the same 7 names, but the function that collects the rows has
  another compiled form than in #115.
- 0x50c0f00 0x53aa8d0 0x592d6d0 0x5a2fe40: the callees that differ from the source window are other compiled forms here than in #115.
- 0x23c3270, the source window of the first group and not one of these rows, is registered as a reader of `Tif`; the variant names it
  compares in #115 are those of a user abstraction setting (default, dexAbstraction and others). It should be looked at.
- Owner doubts, not acted on: 0x2415210 (called from an order book record), 0x2940140 and 0x44983a0 (`OrderTypeWire`, whose owner is
  under review), and seven drops of `VoteGlobalAction` and `ValidatorL1VoteAction` that another list gives to foundation/rust-core.

## Limits

- Names of types and fields are ours. #115 gives texts, sizes, callees and constants.
- "equal" for a callee means equal code outside its fields. Every operand is followed by itself down to its last callee (`judge.py` of
  RE-011-i3917-bridge-compiled-instances after its correction in e79160d09f): below the operands of the 37 compiled functions there is no other text, table or
  constant than in #115, but often another function body or line (columns in `instances.json`).
- 18 places read past the end of a short constant or a jump table in both windows; they are counted as outside the compiled object and decide nothing.
- 46 places stay open: no compiled operand here equals #115 there.
- Builds: Rust 1.95.0, thin LTO, 16, 6 or 4 codegen units, vendored unedited libraries (serde_json 1.0.152), no other flag than v0 symbol names.
- No gate, owner or component record is changed. This is no claim of source or binary equivalence.

## Commands

```
./build.sh OUT readers|writers UNITS                       # builds.tsv; objects of every program in OUT/objects/PROGRAM
python3 instances.py --capture TAG.PROGRAM CAPS OUT/objects/PROGRAM
python3 instances.py --collect CAPS                        # graph.json.xz
python3 instances.py --write | --check | --self-test
python3 -m unittest tests.test_action_wire_i3912_compiled_instances_b_115
```

`offline.log` is the output of `--check` and `--self-test`. `--apply` edits the registry and runs only inside a landing.
