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
or scheduler reachability. The clock paths below narrow this assumption.

Run `python3 research/work-items/RE-001-i3929-connection-completion/verify.py`
from the root with Capstone 5.0.7 and the pinned FDE index. The log gives
each start VA and its bytes. The replay flips bit zero independently in each
byte and requires instruction or operand rejection. The 564 checks include
shared dispatcher slices twice. No additional byte coverage is requested.

## Which suspended state does a clock unwind clean up?

RE-001, node-runtime, base `e558ef9e57`. All addresses below are ELF VAs
for the same pinned Linux x86-64 node. The guard sequences above also run
during unwinding. Four calls to [Unix Timespec::now](../RE-002-node115-std-timespec-source/)
at 0x5c842e0 distinguish the two states even when the first poll reuses
RSP+0x28. Each call-site table row spans exactly the five-byte `mov edi,1`
and the five-byte call. On normal return the caller saves RAX and EDX
eight bytes apart at the indicated frame offset. The action-zero landing
instead saves the exception in RSP+8 and jumps into the indicated guard.
The specialized landing first jumps to a separate spill block.

| Poll | Clock call | Normal RBX offset | Landing | Guard | Join |
|---|---|---|---|---|---|
| 0x2accee0 | 0x2ace726 | 0x2f48 | 0x2acfc56 | 0x2acff23 | 0x2ad007f |
| 0x2accee0 | 0x2acd139 | 0x2038 | 0x2acfce5 | 0x2ad002a | 0x2ad007f |
| 0x2ad0db0 | 0x2ad2744 | 0x2f48 | 0x2ad3c7b | 0x2ad3f4b | 0x2ad40a7 |
| 0x2ad0db0 | 0x2ad1006 | 0x2038 | 0x2ad3d0a | 0x2ad4052 | 0x2ad40a7 |

[slots.py](slots.py) follows normal predecessors backwards from each call,
stopping at overlapping stack writes and then at the defining register writes.
Each of the twelve loads has two possible LEA origins, both giving the
same address within that call's slice. For example, the inner slot RSP+0x28
gets RBX+0x10a8 from 0x2acd6e7 or 0x2ace693 at the first clock call above,
but RBX+0x1128 from 0x2acd0a7 or 0x2acd73e at the second. [unwind.log](unwind.log)
lists every origin. This assumes valid state indices for eight adjacent
relative jump tables per poll (5, 4, 4, 4, 4, 4, 5, 8 entries), normal SysV
returns and private spills without writes through aliases. Both conditional
edges are included. Whether a particular predecessor executes is unresolved.

### Two exits after the nested calls

* Specialized cleanup releases the reference at +0x178 and tests flags
  +0x161 through +0x164 in ascending order. Each optional call rejoins at
  its own flag clear. The second poll's four temporaries start 0x30 bytes
  earlier on the stack. Both polls jump over the shared stream drop.
* Shared cleanup writes another 2 through the saved pointer and calls
  0x2a9fee0 before falling through to the join.

At the join the release order is +0x130, optional +0x138 (flag +0x160),
optional call 0x2ac0710 (+0x15f), +0x140, call 0x2ab1370, optional +0x148
(+0x15e), then +0x150. Each reference decrement skips its slow path on a
nonzero result. Both outcomes of the last decrement converge at 0x2ad0c10
or 0x2ad4c1d. The poll writes 2 to RBX+0x15d, reloads RSP+8 and calls
`_Unwind_Resume` via PLT 0x63f0a50. If a protected cleanup call unwinds,
its LSDA filter (-1) leads instead to a call through slot 0x64df4c0.
The target 0x1680cab references the 36-byte destructor-panic message.

### Why the +0x138 releases cannot be interchanged

The exact 31-byte sequence from the +0x160 guard through the indirect
call opcode occurs eight times in executable .text. Decoding the following
signed disp32 and resolving each dynamic relocation pairs each poll with
three sites in its [whole-task drop](../RE-001-node115-connection-task-drops/).

| Poll call | Task drop (+0x159, +0x2cc, +0x385) | Slot | Target | Size argument |
|---|---|---|---|---|
| 0x2ad00b6 | 0x2aa1640 | 0x64e7270 | 0x5a8c9f0 | 0xb80 |
| 0x2ad40de | 0x2aa3920 | 0x64e7200 | 0x5a8ec60 | 0x6f0 |

Both targets check the -1 sentinel and decrement the count at +8 otherwise.
On zero, their normal and unwind tails pass distinct sizes to 0x635de30.
See the prior [Arc release](../RE-001-i3906-arc-release-pair/) and
[alternate future](../RE-008-node115-alt-future-drops-2a9e0f0/) analyses.
The census is exhaustive only for this encoding. No new coverage, runtime
clock failure, concrete Rust type, or full state-machine equivalence is claimed.

From the repository root on macOS arm64, Python 3.14.5 and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-i3929-connection-completion/unwind.py
python3 -B -m unittest discover -s tests -p test_connection_completion_115.py
```

The replay reruns the original slice checks. Per poll it rejects a swapped
LSDA landing, a one-byte shift of the alternative inner pointer and the other
poll's release target. Inputs stay in memory. No captured code runs.
