# RE-001 #3906: reload of the critical message rules

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x1549950..0x1549e18`, the instance of `FileModTimeTracker<T>::reload_if_changed` that
does not equal the form used for its siblings (`0x2c7e9d0`, `0x57d2f80`, `0x57d37c0` and others)?

Result: 1,224 bytes on both sides, 1,116 raw-equal, 108 in 27 relocation fields, **0 differing bytes outside them**
(1,116/1,116). The 76-byte exception table is equal. Cargo's default codegen units, ThinLTO, no replayed inliner
decisions.

## Findings

- The body checks the time gate, reads the file's modification time, compares it with the stored one, and only then
  reads the file. This instance has the gate inlined; the siblings call it (`0x154ce40`).
- With the gate inlined, the form of the conditions shows. One `if` with four parts joined by `&&` (two of them `let`)
  is exact. An early `return false` after the gate, or nested `if`s, put the shared return block before the error branch
  or duplicate it: 1,146 to 1,260 bytes in 30 other spellings, except two at 1,224 with other registers.
- The file reader is called directly, so it is private to the same codegen unit. It has two users in the node (`0x1549b79` here
  and `0x154a535`, a loader). With `#[inline(never)]` on the reader rustc shares it between crates and calls it through the GOT
  (216 differing bytes at the same length).

## Harness

`harness/base` holds the watcher, the gate, the reader and the rules; `harness/app` only names the functions, so that they
are generated. All other crates come from `src/`. It is the project of
[the ring reload packet](../RE-001-node115-foundation-tracker-reload-ring/) with these three changes and unused parts removed.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), rustc 1.95.0: two builds in new folders give the same files.
- Proof of change: [census.json](census.json) has every operand with its target. Before: 1,243 bytes. After: equal length
  and no difference outside relocation fields.
- Runtime logs: [offline.log](offline.log). Static comparison only; neither the node nor the harness was run.

```sh
python3 -B research/work-items/RE-001-node115-critical-rules-reload/verify.py             # saved bodies
python3 -B research/work-items/RE-001-node115-critical-rules-reload/verify.py --rebuild   # two new builds
```

## Limits

- Operand fields are filled from the node, not linked. Three callees differ here: the clock (264 bytes for 261), the file
  reader (885 for 869, registered from another packet) and the report function, which is a stand-in.
- The rule type is a layout stand-in: two words and a list of strings. Names are inferred. The spelling is one that gives
  these bytes, not proof of the original text.
- The component follows the earlier inventory, a lead and not a proof. No gate changes.
