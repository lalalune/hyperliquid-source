# RE-001 #11362 · Rulings on the open ownership leads of assets and foundation

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issues: #3908 (assets), #3906 (foundation),
#11362 (owners). ELF VAs of `.text` functions.

**This changes no gate and matches no bytes.** It moves no registered window and does not change
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md). It is a reviewed opinion on 333 functions that table lists as leads.

Question: 237 functions of assets and 96 of foundation had no comparison window and only a lead as owner. Which of them are really theirs?

## Result

Status of open functions (no window) at registry commit `85e9e71e93`. 19 of the 333 rows were matched by then; their registered owner is copied.

| Lead table | Ruling | Strength | Functions | Bytes |
| --- | --- | --- | ---: | ---: |
| assets | assets | strong | 1 | 2,446 |
| assets | assets | convention | 16 | 20,646 |
| assets | assets (owner unchanged) | lead | 55 | 118,212 |
| assets | undecided | undecided | 35 | 54,900 |
| assets | exchange | strong | 70 | 325,232 |
| assets | risk | strong | 26 | 45,365 |
| assets | l1-shared | strong | 4 | 11,679 |
| assets | info-api | 2 strong, 2 convention | 4 | 17,587 |
| assets | orderbook 3, evm 1, foundation 1 | strong | 5 | 10,354 |
| assets | Rust sysroot 8, revm 2 | strong | 10 | 34,412 |
| foundation | foundation | 10 proof, 28 strong | 38 | 114,358 |
| foundation | foundation (owner unchanged) | lead | 2 | 15,978 |
| foundation | undecided | undecided | 13 | 26,267 |
| foundation | another component | 2 proof, 18 strong, 3 convention | 23 | 90,945 |
| foundation | Rust sysroot 10, tokio-metrics 1, hashbrown 1 | strong | 12 | 11,510 |

[rulings.tsv](rulings.tsv) has one row per function: the first ruling, the ruling after review, its basis, what changed and why, the evidence, first-party
Locations (`~` = travels, that is, inlined into several components), direct callers, and `open` at that commit.

Strength: **proof** own first-party Location or source-file string. **strong** positive evidence of the kind named in `basis`. **convention** the registry's
filing rule decides, the binary does not. **lead** weak evidence: the old owner stays, `candidate` names the better guess. **undecided** no owner supported.

## How it was made

Two tables were written by hand, then a second reader tried to refute each with separate tools: [assets](skeptic-assets.md), [foundation](skeptic-foundation.md)
(their text is unchanged; row counts there refer to the first tables). Every refutation is applied, and each systematic flaw is applied to all rows it touches:

- **First-party closures in library generics** (assets A to C, flaw 2). The function-owners rule leaves a generic to the library only if it names no
  first-party type or source. A collect, fold, retain or rayon body with first-party code inlined or called per row is not ruled library code here. At the registry
  commit, all 20 registered collect bodies in the same three address runs with a non-base first-party Location are filed under a component, and 46 of 59 that only call
  a first-party helper. So 16 rows keep assets by convention, 12 more are assets leads, and 3 order-batch folds are undecided. From foundation, `0x2373760`,
  `0x5b7ca10` and `0x4550620` become undecided, and `0x158cdc0` (tokio `block_on` with the Slack alert future inlined) stays foundation.
- **One-sided order** is a lead everywhere, also for `0x2bb48c0`, which the review did not name. Four info-api rows of the run in E are leads for the reason given there.
- **D, E** and the overstated rows are leads. `0x55a07e0` and `0x55a12e0` stay strong: only the sentence about copies was false, the two-sided bracket holds.
- **The sentence about copies** is gone from all exchange rows.
- **Foundation refutations**: `0x36740c0`, `0x369f950`, `0x36a1330` are undecided. The six rows without an own Location are strong, not proof, and so is `0x1509b70`,
  whose only Location travels. The bucket guard `0x422d420` calls `l1::median`, so its closure is not base code: lead.
- **Profiled-lock closures**: the lock scope is foundation, as the function-owners rule says. The closure that runs under it goes to the component whose functions
  alone reach it, as in the reviewed moves of that packet. This now holds for all five open closures of both tables. The registered closure
  `0x4fbe360` does not follow it: it is node-runtime, but its only user `0x5a7e540` is consensus code.
- **One rule for types and paths**: the path decides where the binary shows one (`l1/src/bole/` is l1-shared), otherwise the reviewed type owner (TWAP: orderbook).

## Basis, and what verify.py rechecks

[verify.py](verify.py) reads only the binary (through the decoder of the function-owners packet). For every row: size, callers, Locations. In addition:

| Basis | Rows | Rechecked |
| --- | ---: | --- |
| order-bracket | 93 | nearest functions with own Locations on both sides lie in the named module |
| base-block | 17 | inside `.text` 0x14c2a40..0x15ed290, where all 83 functions with first-party Locations cite `base/` only |
| own-location, own-string, crate-location | 11 | the Location or string is in the function |
| cited-neighbours, masked-copy | 6 | the cited Locations enclose the row; the bodies are equal outside operands |
| library-generic | 20 | no first-party Location in the body |
| library-closure, library-calls-first-party | 34 | the l1 Location or the cited callee is there |
| lock-hop | 4 | every caller is a plain lock scope and every user of it holds a Location of the component |
| type-bracket, reviewed | 129 | only size, callers and Locations; the rest is a reading |
| registered | 19 | only size, callers and Locations |

## Limits

- **The symbol-order rule is an inference.** Functions of one code unit stand in the order of their mangled names, so a function between two functions of module
  M is read as part of M. Leave-one-out over functions with a known l1 module: 118 of 121 right with neighbours at most 50 functions away, 131 of 136 at most 300 away. Many
  cases come from a few large blocks. Which files count as shared was chosen by hand.
- **Module is not component.** The bracket shows `l1::exchange`. The component follows the path rule. No action-dispatch path occurs in the binary, so action-dispatch
  cannot be excluded. The registry often decides otherwise: all four bracketed exchange rows matched since are registered elsewhere
  (`0x54c6f10`, `0x54c7b10` fees; `0x2c2e7e0`, `0x556d6c0` orderbook). Read the 70 exchange rows as "not assets, module l1::exchange".
- **Comparison with later windows.** Of the 17 rows with a first ruling that are registered now, 9 agree with it and 8 do not (the four above; `0x2bb2ec0`, `0x547d430`,
  `0x547d910` ruled risk, registered exchange; `0x4e40990` ruled foundation, registered l1-shared). A registered owner is also a choice, not proof.
- **Variants registered under another owner.** Eight exchange rows are variants of ten registered functions ([twins.tsv](twins.tsv)): eight are registered as assets,
  two as fees. All ten stand in the same `l1::exchange` runs. Settle each row together with its variants, or neither.
- A convention row says how such bodies are filed. It does not show which module wrote the closure.
- Leads and undecided rows are still open work for the component that lists them. They are 90 functions (173,112 bytes) of the assets table and 15 (42,245 bytes) of foundation.
- `0x23233c0` and `0x5b487c0` call the clone of a first-party element type; that alone does not make them first-party.
- Outside this table: the old table also has five open proved assets functions. For `0x3bf5120` its only own Location, spot_meta.rs:1206, may be inlined, since
  it stands in the spot_clearinghouse run. It was not ruled on.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-open-lead-rulings/verify.py   # output: offline.log
python3 tools/run_tests.py --only tests/test_open_lead_rulings_115.py
```

Python 3 with capstone 5.0.7 and the target at `artifacts/node/115/hl-node`. The first run decodes all functions (about two minutes). Nothing is executed.
