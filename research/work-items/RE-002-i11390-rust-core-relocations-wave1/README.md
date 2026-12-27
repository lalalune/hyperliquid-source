# RE-002 #11390: the relocation fields of the registered rust-core windows from `0x0` to `0x2ab4180`

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Every node115 window with the dependency tag `rust-core` that starts between `0x0` and `0x2ab4180` and was equal to #115 outside its relocation fields,
whatever component owns it: foundation 3,136, action-wire 53, abci 47, node-runtime 35, exchange 33, evm-rpc 17, risk 14, action-dispatch 11, transport 10, orderbook 9, consensus 8, info-api 8, dex-registry 5, evm 3, assets 2, bridge 1, staking 1. No owner, extent, dependency tag,
denominator or gate changes. Method and rules: [relocation engine](../RE-001-node115-relocation-engine/README.md).

| | |
| --- | ---: |
| windows, bytes | 3,414, 873,568 |
| raw-equal windows after | 3,387 (872,809 bytes) |
| fields | 17,274 |
| fields filled | 17,058 |
| **predicted without reading the field, all confirmed** | **1,365** |
| **only read from #115** | **15,693** |
| of the read fields: another window with the same body reaches the same address | 3,852 |
| of the read fields: supported by one of several copies of the named body, a constant or a jump table | 78 |
| of the read fields: nothing but type and range | 11,763 |
| left open: contradicted | 99 |
| left open: in a refuted window | 83 |
| left open: refuted | 20 |
| left open: jump table entry outside the window's instructions | 6 |
| left open: PLT32 on a rip operand of lea | 4 |
| left open: PLT32 on a rip operand of mov | 4 |

A window is refuted when a destination predicted from its own symbol names differs from the one #115 has; the engine then fills none of its fields, so it stays equal only outside them.

**This is weak evidence about the callees.** A read field is not rebuilt: its destination comes from #115 under the owner's decision of
2026-12-17. For 11,763 of 17,274 fields nothing else supports it. The raw equality of these windows shows their code and
extents, not that the source calls the functions that #115 calls.

## Fields kept open on purpose

The engine accepts a field whose destination is possible; that does not prove the operand. A packet that compiled the callees of its
function records for each one whether the compiled body equals the one in #115 (`referents`, basis `different body …` when it does not).
[contradict.py](contradict.py) reads those records for every selected window, through its evidence and the evidence of the rows it
replaced, and keeps open every field whose destination is such a callee (`contradicted.json`, which the engine pins at `--select`).

For this packet: 11 selected windows come from a packet with such records;
99 fields in 8 windows are kept open for this reason. Limit: the rule
works by address. A copy that reuses one compiled body and calls other instances of a differing callee is not caught; the
3 windows from such packets that reach none of the listed addresses are filled
and may be such copies.

## Reproduce

```sh
P=research/work-items/RE-002-i11390-rust-core-relocations-wave1
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_dependency_relocations_115
```

[offline.log](offline.log) is the output of the first command. `rebuild.py --select` then `--write` rebuild the packet from the registry
as it was (pinned in `previous.json`); `--apply` pointed the registry rows at it. The self-test moved 25 jump tables by one
entry; for 7 of them the moved table still reaches instructions of the window, so the check does not notice it.
