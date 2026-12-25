# RE-005 #3917 bridge invalidation caller frame

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at c53a32486dfe1939f7582465db34f885ac0096ca. MIT probe from
RE-011-node115-bridge-identity-batch-8, RE-009 token fold dependency build.

## Reproduce

From repository root with Python assertions enabled

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-caller-frame
bash "$d/run.sh" >work/frame-replay.log
cmp "$d/offline.log" work/frame-replay.log
sha256sum -c "$d/MANIFEST.sha256"
~~~

Recorded with DEPS=work/bridge-eh.m3gdPA/1/release/deps from the
invalidation-unwind-tables release build. Unset DEPS rebuilds the locked
offline dependencies. Both fresh probe outputs use rustc 1.95.0 ThinLTO
and two codegen units with direct object emission. No captured execution.

## Evidence

Change types: non-ui
Test results: Two identical builds, 65/76 raw frame bytes, 76/76 placed. Seven mutations per build rejected including the last alignment byte.
Proof of change: invalidation-caller-actions preserves the Cargo 80 versus 76 failure. The same Rust input now produces a complete 76-byte FDE without trimming. The object starts it at section offset 0x1ac. The observed sizes are consistent with final section alignment. Compiler flag causality and original linker ordering remain unknown.
Runtime logs: [Raw target, object, relocation and negative results](offline.log).

ELF VA 0x126a3c4 through exclusive 0x126a410 describes
0x3da7c40..0x3da7d5b. Resolve the local CIE back reference to
0x103d604 at +4 and both PC32 references to the caller and its
0x30b978 LSDA at +8 and +17. Placement uses target coordinates,
without masks. See sibling personality-link and caller-actions packets
for the shared CIE binding and call routes. The complete caller matches
outside its relocation fields. The fold called at 0x3da7cf4 differs
from 0x3d3a240 starting at offset 96 beyond those fields.

Controller candidate is only the 76-byte shared frame. No text credit,
integrated helper, runtime unwind, whole ELF or gate claim. Next seek
one build matching the caller and its actual fold together.
