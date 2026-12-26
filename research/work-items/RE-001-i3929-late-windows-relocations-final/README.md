# RE-001 #3929: the relocation fields of 24 windows that landed after their component's placement packet

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Components: action-dispatch, consensus, evm, evm-rpc, exchange, info-api, orderbook and risk (#3915, #3916, #3918, #3919, #3921, #3922,
#3924, #3926). No owner, denominator or gate changes. Method and rules:
[relocation engine](../RE-001-node115-relocation-engine/README.md).

All 24 were equal to #115 outside their fields before; this packet changes nothing but fields.

| | |
| --- | ---: |
| windows, bytes | 24, 68,128 |
| raw-equal windows after | 24 |
| fields filled | 1,030 |
| **predicted without reading the field, all confirmed** | **218** |
| **only read from #115** | **812** |
| of the read fields: compiled constant found at the destination | 7 |
| of the read fields: supported by a body or a jump table | 32 |
| of the read fields: nothing but type and range | 773 |

**This is weak evidence about the callees.** A read field is not rebuilt: its destination comes from #115 under the owner's decision of
2026-12-17. For 773 of 1,030 fields nothing else supports it. The raw equality of these windows shows their code and extents, not that
the source calls the functions that #115 calls. Most callees in the source packets are stand-ins that keep the call boundary, and most
builds have their own source paths, so their panic Locations are known only from #115. The source packets state this window by window.

## Left out

Nine more windows meet the same condition and pass the engine, but their own packets compiled callees and list some whose body differs
from the one #115 calls. Filling the fields would hide a known mismatch, so they stay open until they are compiled with the right types:

| Windows | Packet that lists the callees |
| --- | --- |
| `0x231ad80`, `0x231c0c0` | RE-001-node115-exchange-row-collectors |
| `0x231d2e0` | RE-001-node115-bid-row-collector |
| `0x2c69d40`, `0x55f5e90`, `0x55f6790` | RE-010-node115-vote-dex-asset-values |
| `0x38b7c70` | RE-010-node115-vote-asset-limit-changes |
| `0x42096d0` | RE-010-node115-vote-reference-oracle-changes |
| `0x52b8430` | RE-002-node115-dep-recovery-map-writers |

```sh
P=research/work-items/RE-001-i3929-late-windows-relocations-final
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_late_windows_relocations_115
```

[offline.log](offline.log) is the output of the first command. The self-test moved 25 jump tables by one entry; for 13 of them the
moved table still reaches instructions of the window, so the check does not notice it.
