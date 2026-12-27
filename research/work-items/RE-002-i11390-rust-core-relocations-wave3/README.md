# RE-002 #11390: the relocation fields of the registered rust-core windows from `0x44e0cd0` to `0x10000000`

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Every node115 window with the dependency tag `rust-core` that starts between `0x44e0cd0` and `0x10000000` and was equal to #115 outside its relocation fields,
whatever component owns it: foundation 3,029, node-runtime 103, abci 78, orderbook 28, transport 27, action-wire 25, exchange 25, action-dispatch 22, risk 16, consensus 11, dex-registry 9, l1-shared 8, evm 6, assets 6, bridge 3, info-api 2, evm-rpc 1. No owner, extent, dependency tag,
denominator or gate changes. Method and rules: [relocation engine](../RE-001-node115-relocation-engine/README.md).

Not selected, because bytes outside the relocation fields differ from #115: `0x594e120` (11 bytes).

| | |
| --- | ---: |
| windows, bytes | 3,413, 1,306,334 |
| raw-equal windows after | 3,382 (1,305,637 bytes) |
| fields | 18,335 |
| fields filled | 18,095 |
| **predicted without reading the field, all confirmed** | **1,371** |
| **only read from #115** | **16,724** |
| of the read fields: another window with the same body reaches the same address | 1,739 |
| of the read fields: supported by one of several copies of the named body, a constant or a jump table | 71 |
| of the read fields: nothing but type and range | 14,914 |
| left open: contradicted | 106 |
| left open: in a refuted window | 105 |
| left open: refuted | 11 |
| left open: PLT32 on a rip operand of lea | 7 |
| left open: PLT32 on a rip operand of mov | 7 |
| left open: jump table entry outside the window's instructions | 4 |

A window is refuted when a destination predicted from its own symbol names differs from the one #115 has; the engine then fills none of its fields, so it stays equal only outside them.

**This is weak evidence about the callees.** A read field is not rebuilt: its destination comes from #115 under the owner's decision of
2026-12-17. For 14,914 of 18,335 fields nothing else supports it. The raw equality of these windows shows their code and
extents, not that the source calls the functions that #115 calls.

## Fields kept open on purpose

The engine accepts a field whose destination is possible; that does not prove the operand. A packet that compiled the callees of its
function records for each one whether the compiled body equals the one in #115 (`referents`, basis `different body …` when it does not).
[contradict.py](contradict.py) reads those records for every selected window, through its evidence and the evidence of the rows it
replaced, and keeps open every field whose destination is such a callee (`contradicted.json`, which the engine pins at `--select`).

For this packet: 33 selected windows come from a packet with such records;
106 fields in 17 windows are kept open for this reason. Limit: the rule
works by address. A copy that reuses one compiled body and calls other instances of a differing callee is not caught; the
16 windows from such packets that reach none of the listed addresses are filled
and may be such copies.

## Reproduce

```sh
P=research/work-items/RE-002-i11390-rust-core-relocations-wave3
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_dependency_relocations_115
```

[offline.log](offline.log) is the output of the first command. `rebuild.py --select` then `--write` rebuild the packet from the registry
as it was (pinned in `previous.json`); `--apply` pointed the registry rows at it. The self-test moved 25 jump tables by one
entry; for 2 of them the moved table still reaches instructions of the window, so the check does not notice it.
