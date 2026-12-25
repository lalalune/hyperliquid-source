# RE-009 #11359 · Compact admission through the first begin-block stores

Do corrupt parent fields reach the compact state update, and which bytes change
when multiple admission conditions compete? Linux x86-64 #115 only.
Base 45bdeafe4ff102700e1fd6186ba8396f6b380345 after Boat sync, initial review
bf0aa906413e5f939677e90712503e713629347f.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The supplied lalalune #11359 acceptance question remains valid. The sample
leaf description is stale per src/hl-node/README.md lines 35 and 39 and
src/hl-node/src/engine.rs around 2488. Local roots and blocks still do not
establish signed native replay. No hosting service queried.

## Evidence

Change types: non-ui

Test results: From repository root on Linux x86-64, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0 (59807616e), GNU objdump 2.42.
The script invokes rustc +1.95.0 --edition=2021 -O on replay.rs with a
temporary output under work/. Use the existing work/index/node-115-fde.tsv.

```sh
set -eu
p=research/work-items/RE-009-node115-i11359-b
python3 "$p/replay.py" >work/i11359-b.log
diff -u "$p/offline.log" work/i11359-b.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log records the ELF identity, both complete FDE range
hashes, selected xrefs, conditional targets and counts. Only independent
Rust ran. Initial make doctor passed. Initial make verify timed out during
packet checks, retry passed artifacts/imports then failed on the existing
tools/elf_index.py packet digest mismatch. No shared files changed.

Proof of change: RE-009-node115-abci-apply-block-guards-and-history-prune
identified guard order. RE-009-node115-abci-checkpoint-execution gives
the logical pipeline. RE-017-node115-begin-replay-stores starts already
admitted. This adds a joint byte comparison across those boundaries,
including unchanged bytes on each rejection, competing faults and both
compact round mirrors. It does not claim discovery of the individual guards.

## Observations and interpretation

The abci catalogue and empty seed list give no independent entry evidence.
The indexed FDEs [0x5a04e40,0x5a065f8) and [0x5483850,0x5483f43)
contain the following statically decoded path. Review with

```sh
objdump -Mintel -d --start-address=0x5a04e40 --stop-address=0x5a04fee artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x5483850 --stop-address=0x5483903 artifacts/node/115/hl-node
```

RBX saves the body pointer. Its +0x18 supplies the header pointer.
Header +0x38/+0x40 supplies twelve stack bytes passed via RDX, distinct
from the two parent words at +0x28/+0x30. The guard receiver comes from
context +0x450. The call at 0x5a04fe9 passes its address and the new round
in RCX. Assume normal return of intervening helpers and a stable receiver.
The callee dereferences RSI. SETLE, SETBE and JA distinguish signed date
from two unsigned lanes. The comparison ends immediately before 0x5483903.
INC and CMOVNE retain MAX at overflow. The direct stores clear +0 and
write the round at +0x30, +0xe08 and +0xf28.

Python pairs the manually traced load sites with decoded operand widths,
displacements, branch conditions and destinations. It derives the last
five stores from decoded destinations and sources. Clock copy ranges and
register origins are manually interpreted. Rust uses separate typed
comparisons. The driver checks each exit and all 4344 projected bytes.
The input concatenation is a harness convention, not serialization.

Of 128 combinations (past stop, nonincreasing round, stale state round,
two independent parent words, count and feature), only the clean one
reaches begin. All 128 parent-time bit changes reach 0x5a0626d and all
64 count changes reach 0x5a06290. All 96 incoming clock bit changes
pass this prefix. Thus checking parent equality alone leaves the incoming
clock unconstrained here. Boundary cases include equal freeze, MAX height,
unsigned high rounds and all 256 feature values. Raw clock words exercise
ordering only, including values outside normal calendar ranges.

## Limits

Failure codes stand for edges to diagnostics, not recoverable native errors.
Unchanged state means no modeled prefix stores on rejection, not rollback
of unrelated effects. The fixtures do not dereference native pointers,
execute captured code, or validate whole transactions, heights on the wire,
certificates, truncated checkpoints, restart or recorded roots. No matched
window, normalization, registry row or acceptance credit requested.
