# RE-002 #11390: the relocation fields of the registered rust-std windows

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Every node115 window with the dependency tag `rust-std` and was equal to #115 outside its relocation fields,
whatever component owns it: foundation 600, abci 22, evm 17, node-runtime 4, orderbook 4, evm-rpc 3, action-wire 1, transport 1. No owner, extent, dependency tag,
denominator or gate changes. Method and rules: [relocation engine](../RE-001-node115-relocation-engine/README.md).

| | |
| --- | ---: |
| windows, bytes | 653, 287,542 |
| raw-equal windows after | 652 (287,534 bytes) |
| fields | 5,127 |
| fields filled | 5,125 |
| **predicted without reading the field, all confirmed** | **86** |
| **only read from #115** | **5,039** |
| of the read fields: another window with the same body reaches the same address | 66 |
| of the read fields: supported by one of several copies of the named body, a constant or a jump table | 31 |
| of the read fields: nothing but type and range | 4,942 |
| left open: jump table entry outside the window's instructions | 2 |

**This is weak evidence about the callees.** A read field is not rebuilt: its destination comes from #115 under the owner's decision of
2026-12-17. For 4,942 of 5,127 fields nothing else supports it. The raw equality of these windows shows their code and
extents, not that the source calls the functions that #115 calls.

## Fields kept open on purpose

The engine accepts a field whose destination is possible; that does not prove the operand. A packet that compiled the callees of its
function records for each one whether the compiled body equals the one in #115 (`referents`, basis `different body …` when it does not).
[contradict.py](contradict.py) reads those records for every selected window, through its evidence and the evidence of the rows it
replaced, and keeps open every field whose destination is such a callee (`contradicted.json`, which the engine pins at `--select`).

For this packet: 0 selected windows come from a packet with such records;
0 fields in 0 windows are kept open for this reason. Limit: the rule
works by address. A copy that reuses one compiled body and calls other instances of a differing callee is not caught; the
0 windows from such packets that reach none of the listed addresses are filled
and may be such copies.

The rule was tested on the nine windows that `RE-001-i3929-late-windows-relocations-final` leaves out for this reason (their
packets record callees compiled with another body): all nine were found and 59 fields kept open, so none became raw-equal.

## Reproduce

```sh
P=research/work-items/RE-002-i11390-rust-std-relocations-wave1
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_dependency_relocations_115
```

[offline.log](offline.log) is the output of the first command. `rebuild.py --select` then `--write` rebuild the packet from the registry
as it was (pinned in `previous.json`); `--apply` pointed the registry rows at it. The self-test moved 22 jump tables by one
entry; for 1 of them the moved table still reaches instructions of the window, so the check does not notice it.
