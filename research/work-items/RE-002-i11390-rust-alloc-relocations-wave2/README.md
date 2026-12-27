# RE-002 #11390: the relocation fields of the registered rust-alloc windows from `0x391e790` to `0x10000000`

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Every node115 window with the dependency tag `rust-alloc` that starts between `0x391e790` and `0x10000000` and was equal to #115 outside its relocation fields,
whatever component owns it: foundation 2,252, abci 42, consensus 40, orderbook 37, exchange 34, bridge 31, assets 24, node-runtime 20, l1-shared 18, evm 15, action-wire 11, dex-registry 11, action-dispatch 10, risk 9, staking 6, transport 6, vaults 1, evm-rpc 1. No owner, extent, dependency tag,
denominator or gate changes. Method and rules: [relocation engine](../RE-001-node115-relocation-engine/README.md).

| | |
| --- | ---: |
| windows, bytes | 2,591, 1,685,097 |
| raw-equal windows after | 2,541 (1,684,175 bytes) |
| fields | 21,078 |
| fields filled | 20,813 |
| **predicted without reading the field, all confirmed** | **1,362** |
| **only read from #115** | **19,451** |
| of the read fields: another window with the same body reaches the same address | 695 |
| of the read fields: supported by one of several copies of the named body, a constant or a jump table | 93 |
| of the read fields: nothing but type and range | 18,663 |
| left open: in a refuted window | 126 |
| left open: contradicted | 107 |
| left open: refuted | 32 |

A window is refuted when a destination predicted from its own symbol names differs from the one #115 has; the engine then fills none of its fields, so it stays equal only outside them.

**This is weak evidence about the callees.** A read field is not rebuilt: its destination comes from #115 under the owner's decision of
2026-12-17. For 18,663 of 21,078 fields nothing else supports it. The raw equality of these windows shows their code and
extents, not that the source calls the functions that #115 calls.

## Fields kept open on purpose

The engine accepts a field whose destination is possible; that does not prove the operand. A packet that compiled the callees of its
function records for each one whether the compiled body equals the one in #115 (`referents`, basis `different body …` when it does not).
[contradict.py](contradict.py) reads those records for every selected window, through its evidence and the evidence of the rows it
replaced, and keeps open every field whose destination is such a callee (`contradicted.json`, which the engine pins at `--select`).

For this packet: 55 selected windows come from a packet with such records;
107 fields in 27 windows are kept open for this reason. Limit: the rule
works by address. A copy that reuses one compiled body and calls other instances of a differing callee is not caught; the
28 windows from such packets that reach none of the listed addresses are filled
and may be such copies.

## Reproduce

```sh
P=research/work-items/RE-002-i11390-rust-alloc-relocations-wave2
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_dependency_relocations_115
```

[offline.log](offline.log) is the output of the first command. `rebuild.py --select` then `--write` rebuild the packet from the registry
as it was (pinned in `previous.json`); `--apply` pointed the registry rows at it. The self-test moved 25 jump tables by one
entry; for 21 of them the moved table still reaches instructions of the window, so the check does not notice it.
