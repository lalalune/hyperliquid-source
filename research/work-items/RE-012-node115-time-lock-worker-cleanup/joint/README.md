# RE-012 #3927 · Does the worker match with the actual removal helper?

Linux x86-64 node #115, node-runtime. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0c49ae0447 and [the worker model](../worker.rs) in this change.
Static ELF virtual addresses. The standalone worker comparison used an
opaque removal boundary. Here both worker objects reference the same
compiled [file utility](../../RE-009-node115-file-utils/base/src/fu.rs).

## Reproduce

From repository root, Linux x86-64 rustc 1.95.0 (59807616e), LLVM 22.1.2,
Python 3.12, Capstone 5 and pyelftools 0.33. [build.sh](build.sh) uses
the existing RE-009 offline workspace and its Cargo.lock with SHA-256
`054a3f27c4ec143f3079e9811195a39b34b71e7ebd343d3e14eab777ca436852`.
It retains the worker roots in the app, using that app's allocator,
edition 2024 attributes and base::fu::remove_file_if_exists. ThinLTO,
release overflow checks and 256 units except one app unit. An initial
256-unit app gave 256 versus 243 bytes for 0x5a51980. Neither captured
nor compiled executables run.

```sh
set -eu
j=research/work-items/RE-012-node115-time-lock-worker-cleanup/joint
for x in A B; do bash "$j/build.sh" "work/u82$x"; done
for opt in '' -O; do
    python3 -B $opt "$j/join.py" work/u82A work/u82B >work/joint-replay82
    cmp "$j/offline.log" work/joint-replay82
done
(cd "$j" && sha256sum -c MANIFEST.sha256)
```

## Evidence

[join.py](join.py) checks both complete worker bodies and their earlier
unplaced hashes. At +32 and +102 of 0x5a51980 and +36 of 0x5a515f0 the
same removal symbol now agrees with the 530-byte body at 0x1502b80
through slot 0x64e0a28. [records.json](records.json) preserves both
sides, relocation symbols, GOT destinations, four referenced objects,
unwind records and the failed initializer comparison.

* +408 addresses the 40-byte long-path callback 0x5cad750. Its +9 and
  +24 call the same unlink and __errno_location imports as the short
  path at +144 and +167. +123 names the 24-byte error at 0x64c2fb8
  pointing to the 42-byte unexpected NUL message at 0x948f33.
* +442 addresses 0x64f01c0. +197 and +464 address its state at +24.
  The 32-byte initial image agrees, including state 3. +471 selects
  the table at 0x63fe250. Its two methods at +24 and +32 point to
  0x1568980 and 0x155fd80. Distinct symbols share identical object
  code. Slot order comes from the table, and code alone cannot
  distinguish the copies. +478 selects 0x63fe278, a 24-byte source
  location pointing to library/std/src/sync/once.rs at 219:20.

## Results and limits

[Two-build replay](offline.log) agrees across six unique FDEs and full
object symbols, decoded CFI and LSDA bytes. Raw equality 919/1,093.
Outside 49 four-byte fields 897/897 agree, and 1,093/1,093 after
placement. PC32, PLT32 and GOTPCREL use decoded destination minus
field VA minus four. The two +20 addends above select base+24.
Changing any byte, shifting a destination, shortening or extending
a body or substituting the state object's base for its state field fails.

The function at the initial pointer 0x1568de0 is **2,364 bytes**.
The model supplies only 222. Matching static storage and the two
dispatch methods leaves the actual argument parser open. Remaining
relocation destinations are recorded from the target, with transitive
function identities, dynamic implementations and linked layout still
open. All six bodies overlap existing comparisons including the parent
packet. No additional registry credit or gate change. Next inspect the
initializer's argument collection and parser calls.
