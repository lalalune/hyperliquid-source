# RE-008 #3928 Validator traversal inside epoch cleanup

Staking, Linux x86-64 node #115 only. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0. MIT static replay.

## Evidence

Change types: non-ui

Proof of change: history-iterator left two wrong candidates for the outer
history tree. One of these is the inner validator traversal. Four E8 calls
from the snapshot and validator tree drops converge at ELF VA 0x3909890.
The FDE ends at 0x3909c3a exclusive. See offline.log for raw calls, FDE
coordinates, target and object hex, field offsets and location data.

Test results: 906/938 raw and 938/938 after eight signed S-4-P placements
without masking. One two-CGU writer build now identifies both tree levels.
The other two candidates differ at 86 and 80 bytes after placement. Both
builds agree. Flipping each byte, truncation and moving any destination
by one fail equality. The sibling comparison validates the deallocator
and unwrap slots and both navigate.rs records for all three candidates.

Runtime logs: offline.log, offline builds only. The replay checks the
complete sibling report before reusing its compiler and relocation plan.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0, sibling locked dependencies. Compiler commands and generated
source hashes in history-iterator/offline.log.

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/prepare.sh"
p=$d/validator-iteration
python3 -B "$p/check.py" >work/i3928/vi
cmp "$p/offline.log" work/i3928/vi
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Limits

The identical symbol stem across codegen configurations supports the role
inference. The 16-unit Rust callers still differ in extent. No caller body,
unwind, allocator or linked ELF identity claim. Already registered as
node115-w20-sysroot-mono-3909890. No gate or new registration.
Next test the 320-byte leaf allocation in the nested delegation tree.
