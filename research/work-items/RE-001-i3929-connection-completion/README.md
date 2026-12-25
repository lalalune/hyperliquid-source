# RE-001 #3929 · Which cleanup calls still do work after connection completion?

Linux x86-64 node #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [task drop comparison](../RE-001-node115-connection-task-drops/)
identifies the callees. This replay checks how callers select their return paths.

| Poll | Guard instruction | Guarded call | Inner call | Intermediate call |
|---|---|---|---|---|
| 0x2accee0 | 0x2acff23 | 0x2aa59f0 | 0x2aabe00 | 0x2aac810 |
| 0x2accee0 | 0x2ad002a | 0x2aa1c40 | 0x2aac2a0 | 0x2aace10 |
| 0x2ad0db0 | 0x2ad3f4b | 0x2aa7750 | 0x2aac7d0 | 0x2aace80 |
| 0x2ad0db0 | 0x2ad4052 | 0x2aa1c40 | 0x2aac2a0 | 0x2aace10 |

Each zero guard skips only the temporary's call. On skip or normal return
the caller clears the guard, writes 2 at the next byte and calls the inner
dispatcher. It then writes 2 through a saved pointer before the intermediate
call. Both dispatchers test zero first and compare with 3 next. For 2 the
taken JNE lands directly on pop rbx and ret.

The slot initializers explain how both stores can reach those tests.
All coordinates below are hexadecimal byte offsets from RBX. The inner
and intermediate loads use offsets from their respective RDI arguments.

| Rows | Guard | Inner base + load | Intermediate base + load | Saved outer pointer |
|---|---|---|---|---|
| 1, 3 | 2f79 | 10a8 + 1ed2 = 2f7a | 180 + 2e00 = 2f80 | 2f80 |
| 2, 4 | 2fd9 | 1128 + 1eb2 = 2fda | 210 + 2dd0 = 2fe0 | 2fe0 |

The first poll reuses RSP+28 for different inner bases. A slot number alone
cannot identify the variant. The return-path inference assumes the listed
initializers reach the loads with the same frame and stack coordinates.
The replay checks the LEAs and spills individually, including separated
R13/R12 spills. It does not prove all intervening definitions, unwind paths
or scheduler reachability. Next trace reaching definitions per predecessor.

Run `python3 research/work-items/RE-001-i3929-connection-completion/verify.py`
from the root with Capstone 5.0.7 and the pinned FDE index. The log gives
each start VA and its bytes. The replay flips bit zero independently in each
byte and requires instruction or operand rejection. The 564 checks include
shared dispatcher slices twice. No additional byte coverage is requested.
