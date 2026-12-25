# RE-001 #11389 · JSON reader of the pending agent removals set, 0x1e3c060

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static work only. No gate change.

## Result

0x1e3c060..0x1e3c722 (1,730 bytes) is
`<&mut serde_json::Deserializer<StrRead> as Deserializer>::deserialize_seq` with the serde `BTreeSet<(Address, Time)>`
sequence visitor. The compiled body **matches outside relocations**: 1,545 bytes raw-equal, the other 185 bytes are
four-byte PC32, PLT32 and GOTPCREL fields that [census.py](census.py) checks against their targets (25 function, 13 GOT
function, 2 PLT-or-data, 9 relocated-data operands; [census.json](census.json)). One window is registered, component
`foundation`, dependency `vendored-crates` (owner table: `crate:serde_json`). It is library code, not first-party credit.

This closes the gap that RE-001-node115-p05-pending-removals-json narrowed (ratio 0.991935, one extra 32-byte copy around
`end_seq`). Observations about callers and callees are in that packet: the only direct caller is the `(User, value)` row
seed 0x1dd1000 of `AgentTracker.user_to_pending_agent_removals: SeqMap<User, BTreeSet<(Address, Time)>>`.

## Reconstruction

[build.sh](build.sh) is that packet's build (RE-001-node115-state-json-readers harness with the one field changed) plus
ThinLTO `-Cllvm-args=-import-instr-limit=N`, default 60. Function size by limit ([offline.log](offline.log), `nm -S`):

| `-import-instr-limit` | Size | Note |
|---:|---:|---|
| 60 | 1,730 | matches outside relocations (census.py --write / --verify) |
| 70 | 2,070 | `BTreeMap::insert` inlined; #115 calls it out of line at 0x243d6e0 |
| 100 (LLVM default) | 1,704 | the earlier packet's result: one copy of the tuple after `end_seq` instead of two |

## Inference and unknowns

* The import limit is a per-build ThinLTO knob. That 60 reproduces this function and 75 reproduced the
  `BTreeSet<(u8, usize)>` reader of RE-001-node115-p05-core-writer-set-json shows the harnesses differ from #115 in what
  gets imported into this function's module; it does not show that #115 was built with either value.
* Scratch builds outside this packet (not in offline.log) gave 2,070 bytes at 75 and a 419-instruction body at 85.

## Reproduce

```
bash research/work-items/RE-001-node115-p05-pending-removals-set/build.sh work/p05-prset/L60 60
python3 -B research/work-items/RE-001-node115-p05-pending-removals-set/census.py --verify --rebuild work/p05-prset/L60/target/release/deps
python3 -B research/work-items/RE-001-node115-p05-pending-removals-set/census.py --verify
python3 tools/run_tests.py --only tests/test_vendored_p05_pending_removals_set_115.py
```
