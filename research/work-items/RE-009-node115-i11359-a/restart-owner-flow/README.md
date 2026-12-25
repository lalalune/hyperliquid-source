# RE-009 #11359 · Does the decoded state pointer survive both loops?

ABCI / storage, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5aa3da788308beb754f376f6f5371a654f6a6fb. Static observations.

## Evidence

[Restart reader calls](../restart-drop-pairs/README.md) at ELF VAs
0x1b4600e and 0x4badfbe reach 0x18802e0 and 0x4854da0. Each FDE
covers 3451 bytes. The [earlier suffix](../restart-erased-paths/README.md)
assumed RBP was still the owner and misplaced the indirect jump.
The only indirect jump is +2360 decimal, after restoring the caller's
RBP, through release slot 0x64df4a0. Blocks physically beyond the
return at +2380 branch back to the reloads.

offline.log gives FDE and LSDA addresses, body hashes, raw branch,
definition and operand bytes and incoming owner definitions at offsets
relative to each entry. -1 means unknown. The entry move at +14
captures RDI. The +400 spill at post-prologue RSP+112 is the sole
direct stack write overlapping that word. Each counter loop loses the
owner in RBP. Reloads at +576 and +2133 restore it. All three definitions
can reach the normal +2278/+2290 and exceptional +3418/+3425 field
loads for data and metadata. No unknown reaches any of the 119
RBP-addressed sites per body, including LEAs.

## Implementation and comparison

Enumerate distinct instruction, definition, spill validity, stack depth
and cleanup states to a fixed point. Follow both conditional edges and
add LSDA pads at call return address minus one. Stop at ret, release
tail, resume and panic. Each body reaches 772/776 instructions, excluding
only NOPs. Both graphs and state sets agree. Altering the input register,
spill, either reload or release slot separately fails for each body.
No masks or additional compiled windows.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7. Offline only.

~~~sh
mkdir -p work
b=research/work-items/RE-009-node115-i11359-a/restart-owner-flow
python3 -B "$b/flow.py" >work/i11359-repeat
cmp work/i11359-repeat "$b/offline.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

Assume SysV preserved registers and stack on return and pad entry,
no indirect alias writes into the private spill, and ordinary calls
may return. This overapproximates feasible branches. No runtime,
whole-function Rust identity, snapshot acceptance or gate claimed.
Next resolve the register calls inside the loops to actual slots.
