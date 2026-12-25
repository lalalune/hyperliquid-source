# RE-001 #3914 · BOLE three-attempt simulation: 0x5491190

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends. Component l1-shared
(own Location l1/src/bole/user_state.rs:239:44). Question: which source gives the function that
[RE-001-i3919-bole-three-attempt-5491190-partial](../RE-001-i3919-bole-three-attempt-5491190-partial/) localized?

## Result

| FDE | Bytes | Raw equal | Relocation fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x5491190,0x5492434) | 4,772 | 4,547 | 59 (236 B), all resolved | matched outside the fields |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, no registry dependency.
[check.py](check.py) compares the compiled function with the complete FDE, resolves every field, requires one name per
place and one place per name, and requires that changing one unmasked byte fails. [test_packet.py](test_packet.py)
repeats the checks on the committed bodies. [offline.log](offline.log) has a rebuild with equal output.

**No callee is credited.** `callees` in windows.json compares each compiled callee and constant with the #115 item its
field leads to. The bodies in `checks.rs` are stand-ins and DIFFER, as do the reserve update, the quantity report and
three map helpers of this harness. Three Location constants lead to the right places but hold this harness's own path,
line and column.

## Observations

* The user state comes from the request, or from a lookup by address when the request has none.
* Up to three attempts, with factors none, 0.99 and 0.9. Only an absent amount and a failed attempt lead to the next one.
  An absent amount is replaced by the maximum for the operation. A factor outside [0, 1.01] gives code 2.
* Each attempt works on copies of the reserve and the user state. A reduction scales the leg amount by new shares / old
  shares. An amount of zero, before or after the reserve update, returns no change.
* Interest accrues on the changed reserve after the direction check. Cash plus fee is then compared with its value before.
  * Higher: the difference must equal the amount (code 16), and a supply or repay must not have asked for less than the
    amount (code 5).
  * Equal: code 16.
  * Lower: the difference must equal the amount (code 16).
* A result that raised the balance must also pass a check of the clearinghouse, address, token and amount. Failure gives
  code 5. The partial packet listed that call without its amount argument.

## What the match depends on

Each point removed a difference from the node code during the search.

* The loop is a closure that takes the user state as a parameter and calls a second closure for one attempt. The other
  request fields are captured by value.
* An attempt's result is named before it is stored as the last result. That gives one copy instead of two.
* The operation is split in two: checks and lookups, then a tail call that changes the copies. The direction check is the
  tail `match` of the second part, which gives its error path a separate drop of the user state.
* The reserve update's result goes through a `match` with an explicit return, not `?`. This orders the merged values, and
  with them the register allocation.
* The equal case of the final comparison is a branch of its own inside `after >= before`.
* The flags argument of the reserve update has size zero.
* **Build option.** The crates use `-import-instr-limit=50`, 256 codegen units, and callers in `sim.rs` that keep some map
  operations out of line. These are build devices.

## Inferences

* Names are ours, including the operation names borrow, supply, repay and withdraw.
* Meaning of the codes, cash and fee follows the earlier BOLE packets.

## Limits

Unwind data is not credited. The twin 0x2bb52a0 is not matched here.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-bole-three-attempt-5491190/check.py
python3 -B research/work-items/RE-001-i3914-bole-three-attempt-5491190/check.py --rebuild work/bole-three-attempt-replay
python3 -B -m unittest research/work-items/RE-001-i3914-bole-three-attempt-5491190/test_packet.py
```
