# RE-012 #3927 · CLI future cancellation at 0x2a9ae10

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component node-runtime. Base 5681eb3f756315553746c7684c2ec8a25887cf51.
The [earlier trace](../RE-012-i3927-cli-future-cleanup/README.md) compared
1,744 synthetic cleanup paths. Can the compiler generate the whole FDE,
including all eleven switch targets and shared exception paths?

## Observation

Yes, with the boundary substitutions below. The object has 1,538 equal
bytes out of 1,710 at [0x2a9ae10, 0x2a9b4be). All 1,518 bytes outside
relocations agree. The [48 placements](records.json) give byte equality
over the complete FDE. The range, CFA, CIE, personality, LSDA and types
also agree under the repository unwind reader. Eleven PC32 cells give
all 44 bytes at 0x603404. The switch selects states 3 through 13. Nine
direct calls originate in the FDE starting at 0x2ae1690. The probe's
0x2c40-byte size agrees with five size loads there.

The [executor](../RE-012-node115-cli-execution-dispatch/README.md)
uses the same tag at +0x21a. One detail matters for cancellation. States
11 and 12 share a tail that can release the values at +0x240 and +0x228,
but the second poll starts at +0x220. The store at 0x2ae487c sets both
flags before the first poll. From the zero branch at 0x2ae4bb3 the
[checker](verify.py) follows both sides of each local branch through the
second poll call, 81 instructions. It finds this order on normal returns.

| Address | Effect |
| --- | --- |
| 0x2ae4bf2 | Clear +0x207 before reading +0x228 |
| 0x2ae4c14 | Clear +0x206 before reading +0x240 |
| 0x2ae4d85 | Copy 0x168 bytes to +0x220 through the [memcpy slot](../RE-012-node115-cli-result-boundaries/verify.py) at 0x64df508 |
| 0x2ae4da8 | Poll the new object at +0x220 |

Under ordinary call contracts and absent other writes, those clears
suppress both conditional frees after storage reuse. A nonzero result
from the first poll instead selects state 11 before those clears. This
is a local path observation. It assumes normal returns from opaque calls
and makes no claim about scheduling or paths that enter elsewhere.

## Compiler model and limits

[cli.rs](cli.rs) models liveness across eleven awaits. The profile arm
keeps the string and reset-on-drop value across both awaits and consumes
two options between them. Nested futures produce the state-9 checks.
The [build](build.sh) reuses the MIT allocator, P01 opaque leaves,
shared references and the 32-byte reset model from the repository. It
only emits Rust objects and an auxiliary rlib. No key or input fixture
is supplied. Action names are inferred from the [command table](../RE-012-node115-cli-command-target-table/README.md).
The enum models drop obligations, without reproducing the parser layout.

The 17 direct operands bind the three leaf types, timer, indirect owner
cleanup and unwind resume to the earlier trace. Fourteen GOT references
use the two last-owner slots, sized release and nested panic. Sixteen
PC32 operands select the two halves of the compiler's 32-byte constant
at 0x457d20. The other PC32 operand references the switch. The verifier
checks the actual compiler constant and the target data. The constant
already has a [data registration](../../data-windows/fp-consensus-data-objects-crate-builds.json).
No helper equivalence, original type identity, poll implementation,
independent link or module gate follows from this placement.

The [control](fold.json) removes the separate address use of the
Option<String> destructor. The body shrinks to 1,681 bytes. Three signed
JLE checks on unwind replace the separate capacity tests. This control
fails the extent check. [Tests](../../../tests/test_node_runtime_cli_drop_glue_115.py)
also change each addend and switch cell, a byte outside the operands,
a call destination, a GOT binding, the reset value and the LSDA.

## Reproduction

Run at the repository root with rustc 1.95.0, Python 3.14 and Capstone
5.0.7. [compiler.json](compiler.json) retains the unplaced text, fields,
switch addends, constant and unwind data. [offline.log](offline.log)
records the digest-bound comparison. No captured binary runs.

```sh
p=research/work-items/RE-012-i3927-cli-drop-glue
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild | diff -u "$p/offline.log" -
python3 -B tools/run_tests.py --only test_node_runtime_cli_drop_glue_115.py
```
