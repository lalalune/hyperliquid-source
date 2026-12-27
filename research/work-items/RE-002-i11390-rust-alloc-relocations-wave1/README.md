# RE-002 #11390: the relocation fields of the registered rust-alloc windows from `0x0` to `0x391e790`

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Every node115 window with the dependency tag `rust-alloc` that starts between `0x0` and `0x391e790` and was equal to #115 outside its relocation fields,
whatever component owns it: foundation 2,299, abci 31, bridge 27, exchange 26, consensus 25, evm 13, orderbook 9, info-api 9, evm-rpc 8, action-dispatch 8, l1-shared 7, action-wire 7, dex-registry 7, assets 4, node-runtime 3, transport 1, staking 1, risk 1. No owner, extent, dependency tag,
denominator or gate changes. Method and rules: [relocation engine](../RE-001-node115-relocation-engine/README.md).

Not selected, because bytes outside the relocation fields differ from #115: `0x24842d0` (2 bytes), `0x26707f0` (26 bytes), `0x364fda0` (26 bytes).

| | |
| --- | ---: |
| windows, bytes | 2,580, 1,939,761 |
| raw-equal windows after | 2,437 (1,937,039 bytes) |
| fields | 21,876 |
| fields filled | 21,128 |
| **predicted without reading the field, all confirmed** | **1,786** |
| **only read from #115** | **19,342** |
| of the read fields: another window with the same body reaches the same address | 3,824 |
| of the read fields: supported by one of several copies of the named body, a constant or a jump table | 69 |
| of the read fields: nothing but type and range | 15,449 |
| left open: in a refuted window | 512 |
| left open: refuted | 129 |
| left open: contradicted | 100 |
| left open: compiled constant is not at | 7 |

A window is refuted when a destination predicted from its own symbol names differs from the one #115 has; the engine then fills none of its fields, so it stays equal only outside them.

**This is weak evidence about the callees.** A read field is not rebuilt: its destination comes from #115 under the owner's decision of
2026-12-17. For 15,449 of 21,876 fields nothing else supports it. The raw equality of these windows shows their code and
extents, not that the source calls the functions that #115 calls.

## Fields kept open on purpose

The engine accepts a field whose destination is possible; that does not prove the operand. A packet that compiled the callees of its
function records for each one whether the compiled body equals the one in #115 (`referents`, basis `different body …` when it does not).
[contradict.py](contradict.py) reads those records for every selected window, through its evidence and the evidence of the rows it
replaced, and keeps open every field whose destination is such a callee (`contradicted.json`, which the engine pins at `--select`).

For this packet: 58 selected windows come from a packet with such records;
100 fields in 48 windows are kept open for this reason. Limit: the rule
works by address. A copy that reuses one compiled body and calls other instances of a differing callee is not caught; the
10 windows from such packets that reach none of the listed addresses are filled
and may be such copies.

## Reproduce

```sh
P=research/work-items/RE-002-i11390-rust-alloc-relocations-wave1
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_dependency_relocations_115
```

[offline.log](offline.log) is the output of the first command. `rebuild.py --select` then `--write` rebuild the packet from the registry
as it was (pinned in `previous.json`); `--apply` pointed the registry rows at it. The self-test moved 25 jump tables by one
entry; for 15 of them the moved table still reaches instructions of the window, so the check does not notice it.
