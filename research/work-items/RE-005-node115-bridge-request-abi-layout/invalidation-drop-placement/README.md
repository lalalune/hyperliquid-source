# RE-005 #3917 bridge invalidation drop call and data placement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at c5921af4f0f81028add32c3e3355cd4758953f89. Static ELF analysis only.

## Reproduce

From repository root with assertions enabled, Capstone 5.0.7 and
the existing MIT RE-009-i3923-bridge-message-token-fold-115 probe

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-drop-placement
bash "$d/run.sh" >work/drop.log
cmp "$d/offline.log" work/drop.log
~~~

The recorded comparison reuses both saved independent Cargo builds from
invalidation-unwind-tables. The command repeats both locked offline
ThinLTO builds with the same flags. Input hashes and versions are logged.

## Evidence

Change types: non-ui
Test results: Two identical Rust results, 542/593 raw and 593/593 placed. All thirteen alternate bindings and two call opcode changes rejected per build.
Proof of change: The sibling unwind packet left 51 differing bytes in these bodies. All are now reproduced using the object relocations without masks. Both direct edges into token drop and all six recursive calls resolve to the same placed symbol.
Runtime logs: [Offline bytes, complete differences, relocations and controls](offline.log).

The cleanup call at ELF VA 0x3da7d24 reaches vector drop. Full FDE
comparisons in the bridge probe are as follows.

| Existing registry ID | Start | Raw | Placed |
| --- | --- | ---: | ---: |
| node115-w20-unattributed-b-3d93f40 | 0x3d93f40 | 169/192 | 192/192 |
| node115-action-wire-struct-3d8fae0 | 0x3d8fae0 | 373/401 | 401/401 |

Retain both existing owners. The additional evidence is the joint
placement from one bridge harness, including the dispatch dependency.
No new text registration or duplicated data credit requested.

For each four-byte field compute binding plus signed addend minus field VA.
PC32 uses the independently located table from invalidation-token-dispatch.
PLT32 uses the local Token symbol placement or the unique stub jumping
through the _Unwind_Resume JUMP_SLOT. GOTPCREL uses RELATIVE entries
for sized free and panic during cleanup, based on entry identities in
RE-011-node115-bridge-identity-batch-8. The malloc slot serves as a
negative control. Recursive calls already resolved by rustc are decoded
from the matched bytes.

## Limits

Placement assumes known text VAs. It does not predict the global layout,
validate external implementations or establish runtime behavior.
The enclosing v_from probe still differs in extent (285 versus 283)
and is excluded. No gate requested. Next compare caller instruction
selection around the conversion and error exits.
