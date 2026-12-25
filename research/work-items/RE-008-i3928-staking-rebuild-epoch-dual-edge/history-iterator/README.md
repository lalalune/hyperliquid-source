# RE-008 #3928 Destructive traversal of the epoch history tree

Component staking, Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bf0646f18bc398f588a857f37b06b5e09b9d7aca. MIT replay using
the history-insert Rust type and writer, existing dependency licenses.
Observation of emitted code and data, inferred type assignment.

## Evidence

Change types: non-ui

Proof of change: history-ownership produced a 958-byte dying_next for
the 938-byte FDE [0x3906900,0x3906caa) in ELF VAs. Replaying its
16-unit build first verifies the old mismatch. Recompiling the same ty
and writer sources with two codegen units yields three 938-byte
dying_next definitions. Only the symbol with hash 89bd82d0c3d4198c
matches and shares the original history drop symbol reference before
the LLVM local suffix. Target tree and guard calls at 0x3932f61,
0x3932f9b, 0x38f2e40 and 0x38f2e7b reach this single FDE.

Test results: two builds agree. 906/938 raw, 938/938 after placement.
Eight signed S-4-P fields, no masks. GOTPCREL offsets 233, 302, 499,
904 reference 0x64df4a0 (relative addend 0x635de30), 917 and 932
reference 0x64df830 (0x1680c10). PC32 offsets 911 and 926 lead to
0x646ebc0 and 0x646ec38. Both 24-byte records match before relocation.
Each object's absolute pointer relocation at offset zero selects the
same 95 bytes at string section offset 457 as the target relative
addends at 0x43a956. These identify alloc btree navigate.rs line
600 column 48 and line 198 column 39. Count the path once.

Runtime logs: offline.log includes object and target bytes, relocation
records, calls, compiler flags, input hashes and difference positions.
The other two candidates retain 86 differences each after placement.
Single-byte flips, shifted fields, truncated code/path and shifted
location records fail equality. No captured execution.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc
1.95.0. The prerequisite replays the sibling locked offline build.

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/prepare.sh"
p=$d/history-iterator
python3 -B "$p/check.py" >work/i3928/iter2
cmp "$p/offline.log" work/i3928/iter2
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Limits

Already registered node115-w20-sysroot-mono-3906900. No new registration
or gate. Separate compiler configurations do not establish a single
linked caller/callee build. Slot endpoint bodies, unwind data, other
ownership mismatches and whole ELF remain open. Next compare the nested
validator map drop at 0x3934c80 under a common build configuration.
