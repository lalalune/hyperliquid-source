# RE-008 #3928: 115 staking windows are raw-equal once their recorded destinations are placed

- Component: staking (issue #3928); task RE-008
- Target: Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim status: observation (115 bodies equal the node byte for byte). No gate changes; staking identity stays open.
- Static only: the node is read as data, nothing is executed.

## Question

Most staking functions of the inventory matched the node only outside their relocation fields. For which of them did
the packet that matched the code already record the destination of every relocation?

## Method

1. A window is a candidate when every relocation has a recorded destination address or GOT slot. The destination
   stands in the relocation record itself (49 windows) or in the bindings list of the same window (66, of which 17
   in a row that a later packet had replaced). 115 windows from 78 packets, among them the five MessagePack and JSON
   map readers of CStaking (21 to 25 KB each) and the reward distribution 0x422abf0.
2. rebuild.py takes the unlinked compiled body and the records of that packet and computes each field as S + A - P.
   Three record forms occur: the destination itself (3,324 fields), a GOT slot (143) and, when the addend is not
   negative, the referenced address inside an object (49).
3. All destinations are checked and all fields are computed before the .text of these windows is read.
4. The placed body is then compared with the node.

## Result

| Measure | Value |
| --- | ---: |
| Windows, all raw-equal | 115 |
| Code bytes | 223,318 |
| Raw-equal bytes before | 211,060 |
| Gain | +12,258 |
| Relocations placed | 3,516 |
| Relocations left | 0 |

How each destination was checked here:

| Check | Fields |
| --- | ---: |
| start of a registered function window | 1,899 |
| GOT slot whose dynamic relocation resolves to the recorded target | 143 |
| GOT slot that resolves to a registered function or an import | 378 |
| GOT slot that resolves to a data object | 31 |
| GOT slot that resolves to code without a registered window | 2 |
| PLT entry whose import name is the recorded symbol | 22 |
| PLT entry of an import; the record gives no symbol name | 39 |
| literal bytes at the destination equal the recorded literal | 47 |
| data address taken from the source packet, not checked again here | 955 |

Controls: each of the 3,516 destinations moved by 8 bytes is rejected, as are one changed instruction byte and a
4-byte shift of the window in all 115 windows.

## Limits

- The destinations are not predicted here. The source packets identified them while matching the code, by callee
  code, literals, pointees, jump tables or import names; how is described in each source packet. The 955 data
  addresses of the last row rest on that work alone.
- Being equal to the node shows that the recorded destinations are the linked ones. It does not show that a
  separate link of this source would lay them out there.
- The other relocation-qualified staking windows are not covered: their records name no destination for at least one
  relocation, and most name no symbol either.

## Reproduce

    python3 -B research/work-items/RE-008-i3928-staking-bound-relocations-115/rebuild.py            (compare with the committed files)
    python3 -B research/work-items/RE-008-i3928-staking-bound-relocations-115/rebuild.py --write
    python3 -B -m unittest tests.test_staking_i3928_bound_relocations_115

The registry rows keep the replaced body, evidence and relocation records as prior_candidate; rebuild.py reads them
from there. Output: offline.log.
