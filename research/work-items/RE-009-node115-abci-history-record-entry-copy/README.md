# RE-009 · History record helper, Entry instance, CGU copy `0x2754c70`

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` (issue #3923). Follow-up to
[RE-009-node115-abci-history-record-entry](../RE-009-node115-abci-history-record-entry/README.md) (`0x420b9c0`).

| Function | #115 half-open FDE | Bytes | Equal before relocation | Equal outside RELA fields | Fields bound by identity |
| --- | --- | ---: | ---: | ---: | ---: |
| record, copy | `0x2754c70..0x2754e4c` | 476 | 425 / 476 | 420 / 420 | 11 / 14 |

The body is relocation-qualified, not raw-equal, and is newly registered as one first-party abci window (476 bytes).
Binding is partial: 3 of 14 relocation fields reach drop glue that is not instruction-identical to the original callee.
No gate in `research/progress.json` changes.

## Method

No new compile. [entrycopy.py](entrycopy.py) loads the pinned `bodies.bin` and `compiled.json` of the first packet
(checked against its MANIFEST), compares the body with every 476-byte `.text` FDE, and compares every relocation
destination of the copy with the original one. Callees are compared as instruction streams with rip displacements and
external branch targets masked (one level deep: their own callees are not compared).

## Observations (offline.log, compiled.json)

* Exactly two 476-byte FDEs qualify: `0x420b9c0` (already registered) and `0x2754c70`.
* Identity-bound (11): GOT slots and `_Unwind_Resume` at the same destination; two panic `Location` copies with the same
  file pointer `0x4449e9`, line and column; three clone helpers that are registered CGU copies with identical instruction
  streams (`0x245d570`/`0x3920a30`, `0x24f81b0`/`0x457f2f0`, `0x245e760`/`0x391c6a0`); `insert` `0x2dbe650` and
  `pop_first` `0x2dd0070`, instruction-identical to `0x3cdba10` and `0x3ceb5a0` (both pairs unregistered).
* Not identity-bound (3): two calls to `0x2782c30` (54 instructions) where the original calls `drop_in_place<Entry>`
  `0x4233cd0` (80), and one call to `0x2779400` (13) where the original calls `0x4231680` (43). Both copies read the same
  fields (`+0x10`, `+0x18`, `+0x30`, `+0x38`, `+0x40`) with the same 40-byte element stride; the originals inline a BTree
  drain that the copies call out of line (`0x246e590`).
* Callers of `0x2754c70`: `0x2adce40` and `0x2cc1120`, the same two functions that call data-path copy `0x2c7d5f0`
  (see [RE-009-node115-abci-state-data-path-copies](../RE-009-node115-abci-state-data-path-copies/README.md)).

## Inferences

* `0x2754c70` is the same `Tracker<Entry>::record` monomorphisation emitted in a second codegen unit, together with copies of
  the restore loader; the differing drop glue reflects per-CGU inlining, not a different `Entry` type. This rests on the
  layout match above and is not proven byte-for-byte.

## Not established

* A probe reproducing `0x2782c30` and `0x2779400` (and so closing the 3 remaining fields) is not built.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-history-record-entry-copy/entrycopy.py
    python3 -m pytest -q tests/test_abci_history_record_entry_copy_115.py
