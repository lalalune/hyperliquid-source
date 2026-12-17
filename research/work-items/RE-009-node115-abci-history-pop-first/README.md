RE-009 · `L1Map::pop_first` behind the ABCI history trackers (`0x3ceb040`, `0x3ceb5a0`)
====================================================================================

- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Work**: issue #3923. These are the open `pop_first` callees of the two history record helpers, `0x420b900` and `0x420b9c0`.
- **Question**: what is the history container, and when does it change representation?
- **Result**: the container has the code shape of foundation's `base/src/l1_map` `L1Map<u64, V>`. Two complete bodies are relocation-qualified. No gate changes.

| `V` (local layout) | #115 range | Body bytes | Equal non-relocation bytes | Relocation fields |
| --- | --- | ---: | ---: | ---: |
| `BTreeSet<[u8; 20]>` | `0x3ceb040..0x3ceb2ee` | 686 | 662 / 662 | 6 |
| `Item` (72 bytes) | `0x3ceb5a0..0x3ceb874` | 724 | 700 / 700 | 6 |

The windows are tagged `foundation`, because the method belongs to `L1Map`. They add nothing to the first-party ABCI count.

Finding
-------

After popping, either body tests for the tree representation with fewer than 32 rows. If so it takes the tree, collects it into a deque and stores the compact form. `insert` at `0x3ce1720` makes the same 32-row test first, promotes a miss at 64 rows, and panics with `Out of bounds access`. These are the limits already in `src/node115-base/src/l1_map.rs`.

This **corrects the stand-in** in the `RE-009-node115-abci-history-record` and `-history-record-entry` probes. That type promotes at 32 rows and never returns to the compact form. Both packets left these callees open, and their own matched bodies are unaffected.

The inputs do not prove the names `Item`, `Tracker`, `AddrSet` or `HeightMap`.

Controls
--------

`probe/src` is compiled by `rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=bin -Ccodegen-units=16`, with no dependencies. Each change below is rejected for both bodies:

| Change | Body bytes |
| --- | --- |
| No demotion after the pop | 342, 357 |
| Demote below 33 rows | 686, 724 |
| `L1Map` in the caller's module (the sret pointer is not returned) | 683, 721 |
| `-Ccodegen-units=1` | 2959, 3477 |

A flipped opcode is rejected, and a changed displacement is detected by the destination readback.

Limits
------

- Three callees of `0x3ceb5a0` have no registered window: `0x3db01e0`, `0x3932c30` and `0x3d10dd0`. They are bound by compiler symbol only and marked `open_callee` in `compiled.json`.
- Both `insert` bodies stay open: `0x3ce1720` (1,059 bytes) and `0x3cdba10`. The closest probe for the first is 1,032 bytes. It lacks the stack copy of the value that #115 makes before it replaces an occupied row. 132 source variants of that path were tried and none reached 1,059 bytes.
- Text only. LSDA and unwind metadata are not compared. The captured node was never executed.

Evidence
--------

- Change types: non-ui
- Test results: [offline.log](offline.log)
- Proof of change: two windows that had no registered comparison before.
- Runtime logs: [offline.log](offline.log), static comparison only.

```sh
python3 -B research/work-items/RE-009-node115-abci-history-pop-first/record.py --out work/pop-first
python3 -B -m unittest tests/test_abci_history_pop_first_115.py
```
