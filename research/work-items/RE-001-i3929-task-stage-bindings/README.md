# RE-001 #3929 · Task cleanup and poll forwarding

Foundation. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e558ef9e57044b574eaedf34351c5647cdc0fb97. All addresses below
are ELF virtual addresses, ranges half open. No acceptance gate change.

Two prior investigations stopped before registration. The [cleanup
study](../RE-001-node115-entry-start/stage-cleanup-15dc090/) proposed a
169-byte body but its repository verification stopped on a different
input. The [forwarder census](../RE-002-node115-abci-poll-forward-thunks/)
excluded one five-byte body because the destination was still unknown.
Can both be accounted for by the Rust caller, helper and unwind evidence
now on main? They are distinct tasks. No direct edge between them is implied.

| Complete FDE | Before placement | Outside fields | After placement |
|---|---:|---:|---:|
| 0x15dc090..0x15dc139 | 153/169 | 149/149 | 169/169 |
| 0x1715970..0x1715975 | 1/5 | 1/1 | 5/5 |

## Cleanup

The [checker](stage.py) independently rebuilds the existing MIT
[stage model](../RE-001-node115-entry-start/stage-cleanup-15dc090/stage.rs)
twice. It reads the two caller sites in the 209-byte task destructor
at 0x15e4ea0 and resolves both to the same stage. The call at +31
has landing pad +164 and action 0. At +115 the pad is +122 and the
action is 1. Treating those calls as interchangeable would give the
wrong action on the cleanup path.

The [object record](stage.json) retains the three unplaced functions,
symbols, field kinds, destination assignments and addends. The two
indirect calls in the stage body have distinct unwind destinations.
The first protected interval (+32, length 5) reaches pad +147, where
the cleanup calls the tag-zero helper at 0x15e7680. The second (+67,
length 5) reaches +125 and the tag-one helper at 0x15e7650. These
bindings are empirical. The two helpers have the same shape, so the
object alone cannot order them. Both 43-byte comparisons must also
match, including their indirect release through slot 0x64df4a0. Its
relative relocation names 0x635de30. The checker follows the resume
stub at 0x63f0a50 through the PLT jump slot to the dynamic symbol.

Only the five object relocations in the stage are applied. Each
displacement is the assigned address minus the field address minus
four. The [output](stage-placed.bin) is derived from the compiler
section. No target operand bytes are copied. All 17 bytes of the
exception table agree, including the final unprotected interval.
The CIE and personality match. The object CFA program has four extra
trailing zero bytes. [The log](stage.log) shows both programs.
The two cleanup helper FDEs were already counted and are excluded.

## Poll

[The second comparison](poll.md) checks the table and the new
destination evidence. Its one PLT32 field uses the observed inner
poll address. These placements measure the two local bindings without
predicting link order, payload types, transitive behavior or whole ELF
identity. Next resolve the code constructing the poll table receiver.

## Offline replay

Run at repository root on macOS arm64 with Python 3.14.5, rustc 1.95.0
and the x86_64-unknown-linux-gnu target. Both scripts use object
emission only. No captured or compiled target code runs.

```sh
p=research/work-items/RE-001-i3929-task-stage-bindings
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/stage.py" | diff -u "$p/stage.log" -
python3 -B "$p/poll.py" | diff -u "$p/poll.log" -
python3 -B -m unittest discover -s tests -p test_task_stage_bindings_115.py
```

Controls change one bit at each of 174 positions, swap both cleanup
targets and substitute two incorrect poll destinations. Tests also
perturb each release, cleanup and resume relocation independently.
