# RE-010 #3924: function list of action-dispatch, decided from the binary

- Component: `action-dispatch` (part of #3924). No gate changes, no window moves, and nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up action-dispatch, if the list is not taken from the registry, and what does the identity bar still miss for them?
- It replaces the count of the [earlier inventory](../RE-010-node115-action-dispatch-function-inventory/README.md) (763), whose sets start from the registry.

## Result

The totals are in [summary.json](summary.json) and [measure.json](measure.json); this table is of 2026-12-26.

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **755** | **829,818** |
| strong: a switch over the 92 actions, or the wrapper or handler of an action | 535 | 706,801 |
| probable: selected by the arm of a key or group selector, hands an action to a router, or is an admission check | 99 | 43,693 |
| weak: registered here, and nothing in the body shows an owner ([weak.tsv](weak.tsv)) | 121 | 79,324 |
| owned, raw-equal window | 723 | |
| owned, equal outside relocation fields | 25 | |
| **owned, no window** ([open.tsv](open.tsv)) | **7** | |
| undecided and not counted ([undecided.tsv](undecided.tsv)) | 6 | 51,038 |

Raw-equal is not proof of operand content: many of these windows got the values of their relocation fields from the target.

**Correction.** The first version of this packet (`576a1f032f`) was measured in a checkout that also held evidence nobody had committed: data windows and unwind verdicts of the packets named `agy-…-closure`.
So 101 of its unwind verdicts and 100 of its data rows rested on files that are not on main, and it reported 30 open unwind records and 9 open `.rodata` addresses, which was too few. The tables now come from a clean tree of `origin/main` at `9fcde3dbc9`. Which functions the rules give to the component did not depend on it.

## Rules

No panic Location of #115 names a file of this component, no type belongs to it, and the scope in `research/components.json` is "handler splits and central dispatch". So the scope is stated by what the
binary shows, before R7 of the [ownership rules](../RE-001-node115-ownership-rules/rules.md):

| Rule | A function belongs to action-dispatch if | Functions |
| --- | --- | ---: |
| D1 | it is a switch over the 92 variants of `Action`: it loads a jump table of 92 entries that all lead into itself. Six routers, three key selectors, three group selectors, one delay selector | 13 |
| D2 | an arm of a router leads to it (wrapper or handler of one action, strong), or an arm of a key or group selector calls it and at most 60 functions use it (probable) | 608 |
| D3 | it hands an action to an outer router and holds no line of another component | 6 |
| D4 | at least 90 of the 92 wrappers of one copy call it, or call a function with the same code, and it is no library code | 7 |

Evidence for another component comes first: a strong or probable answer of the ownership rules, a first-party line that does not travel (R5a), a library tag (R2), and one published decision
([decisions.tsv](decisions.tsv): the handler of `validator_sign_withdrawal` works on Bridge2). So the handlers of vault_transfer, withdraw3 and user_outcome stay with action-wire, cvalidator with exchange,
register_validator and cuser_modify with staking.

D1 to D4 do not read the registry: with an empty registry the same 634 functions come out (`inventory.py --check`). Callers alone decide nothing (R6). A function that a handler
calls is therefore listed as `not dispatch`, with a lead; its own owner is open.

**Undecided:** six functions without a window that the owner table has here only because of their callers: the bodies behind the
liquidation arm (`0x2c28f20`, `0x5561980`, `0x55650b0`, `0x2d40ae0`, `0x592fd30`, `0x5932490`). If they are counted, the list has 761 functions.

**Owner moves that the rules ask for** ([moves.tsv](moves.tsv)); none is made here:

- In, 10 (23,737 B): the handlers of evm_raw_tx (evm, 3), claim_rewards (assets, 2), reassess_fees (fees, 2), vote_eth_finalized_withdrawal (`0x2c02dd0`, dex-registry), `0x273f660` (dex-registry) and cdeposit (`0x2c6bbf0`, exchange).
  The ownership rules and the lists of the other components give no strong or probable row for their owner on main. The other copies of claim_rewards, vote_eth_finalized_withdrawal and cdeposit are already here.
- Out, 14 (1,770 B): drop glue bodies to `foundation/rust-core`.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the owned functions again.

| Part | Count | Open |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 755 | 593 equal, 31 equal except for padding, 125 without a verdict (7 of them have no window). Six differ: the call-site ranges of `0x2bda7c0`, `0x2bdbaa0`, `0x55f99b0`, `0x55faa80`; the frame and table of `0x54a2f90`, `0x54a3a00` |
| `.rodata` addresses ([data.tsv](data.tsv)) | 172 | 97 in no registered data window |
| `.data.rel.ro` addresses | 56 | 17 |
| `.data` addresses | 1 | none |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 1,388 | 87 without a window |
| Functions only taken by address | 5 | none |
| Calls and jumps through a register or a table | 911 | no static target; not resolved |

Padding means that the four bytes at the end of an object file occur on one side only
([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)); the records themselves are equal. The addresses are in `measure.json`.

## Limits

- Action names come from the [switch packet](../RE-010-node115-dispatch-switches/README.md) and are inferred there. The wrapper and handler of each arm come from the
  [entry inventory](../RE-010-node115-action-entry-inventory/README.md); the check compares them with the call graph.
- A handler is the entry of an action. Its logic may work on the state of another component, and an inlined line that travels says nothing about that.
- The 121 weak functions are helpers of handlers. They stay as on main and prove nothing.
- "In a data window" means that a registered comparison covers the address, not that each reference was compared.
- Owner, compare state and data windows are those of the checkout at the time of the run, so run it in a clean tree of main: the unwind sweeps are found by folder name, committed or not.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary once into `work/` (two minutes, 750 MB); [light.py](light.py) keeps the call graph in a small file, so later runs stay below 750 MB.

    python3 -B research/work-items/RE-010-node115-action-dispatch-binary-inventory/rebuild.py
    python3 -B tools/run_tests.py --only tests/test_action_dispatch_binary_inventory_115.py

[scan.py](scan.py) and [features.py](features.py) are those of the [staking list](../RE-001-node115-staking-binary-inventory/README.md), measure.py nearly so. [offline.log](offline.log) is the output of the checks. Code: MIT.
