# RE-001 #3914 · BOLE single operation preview: 0x548ebd0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends. Component l1-shared
(own Location l1/src/bole/user_state.rs:239:44). Question: which source gives the function that
[RE-001-l1-shared-bole-capped-change-548ebd0-partial](../RE-001-l1-shared-bole-capped-change-548ebd0-partial/) localized?

## Result

| FDE | Bytes | Raw equal | Relocation fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x548ebd0,0x548f424) | 2,132 | 2,037 | 26 (104 B), all resolved | matched outside the fields |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, no registry dependency.
[check.py](check.py) compares the compiled function with the complete FDE, resolves every field, requires one name per
place and one place per name, and requires that changing one unmasked byte fails. [test_packet.py](test_packet.py)
repeats the checks on the committed bodies. [offline.log](offline.log) has a rebuild with equal output.

**No callee is credited.** `callees` in windows.json compares each compiled callee and constant with the #115 item its
field leads to. The bodies in `checks.rs`, the quantity report and the reserve update of this harness DIFFER; the matched
source of the reserve update 0x5a0b300 is in RE-001-bole-reserve-update-5a0b300. The Location constant leads to the right
place, but holds this harness's own path and line.

## Observations

* Amount zero, before or after the reserve update, returns no change and amount zero.
* Order: find the reserve, read its equity, clone the user state, take the leg, update a copy of the reserve, update the
  leg amount, utilization limit, health level, minimum leg, direction check.
* A reduction scales the leg amount by new shares / old shares. Old shares zero and new shares above old are two separate
  error stores of code 12. An addition adds with the quantity report and saturates.
* The utilization limit applies when borrow and reduce differ and the reserves flag at +0x28 is set: 0.95e14 for
  selector 0, 0.9e14 for selector 2, none otherwise. Above it: code 4.
* Health is computed for a new borrow, and for a supply reduction when the first word of the changed reserve is set.
  A level below the requested one gives code 1.

## What the match depends on

* The health condition sits in a helper of its own, with the reserve word read by reference before the test.
* `amount` is copied to a new binding after the update. Otherwise the last store reads it from memory again.
* The two share tests are written in the preview, not in a method of the leg. In a helper LLVM merges their stores.
* The new user state is built, then moved into the mutable binding. Without the move two stores swap places.
* The quantity report must be able to unwind, as in the node's landing pad table.
* **Build option.** The crates use `-import-instr-limit=50`, 256 codegen units, and callers in `sim.rs` that keep some map
  operations out of line. These are build devices. With LLVM's default limit the function is 2,135 bytes.

## Inferences

* Names are ours. The error enum has 13 variants because 13 is the success niche of the minimum leg check.
* Meaning of borrow, reduce, health levels and limits follows the earlier BOLE packets.

## Limits

Unwind data is not credited. The twin 0x2bb98a0 is not matched here: it calls a private copy of the reserve update that takes
the skip byte by value.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-bole-preview-548ebd0/check.py
python3 -B research/work-items/RE-001-i3914-bole-preview-548ebd0/check.py --rebuild work/bole-preview-replay
python3 -B -m unittest research/work-items/RE-001-i3914-bole-preview-548ebd0/test_packet.py
```
