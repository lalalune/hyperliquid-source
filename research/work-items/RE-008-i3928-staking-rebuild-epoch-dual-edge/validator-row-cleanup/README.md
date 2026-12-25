# RE-008 #3928 Validator row cleanup during snapshot destruction

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e. MIT offline probe.

## Evidence

Change types: non-ui

Proof of change: RE-008-alt-vote-trackers records 147/155 raw bytes for
0x45367e0 with twelve possible placements and only FDE checks for calls.
The validator slice at 0x452bde0 calls this row at +284 during cleanup.
Its normal loop calls 0x3905690 at +230. The paired Rust snapshot writer
now independently selects the row via insert, history tree, snapshot and
slice relocations. The slice cleanup symbol takes a tuple containing a
32-byte key and Validator. Its +32 load tests the nested map, +87 scales
ring capacity by 32 and +134 calls the consuming delegation iterator.

Test results: offline.log records both builds, ELF VA FDEs, Rust symbol
chains, raw object and target bytes and signed S-4-P placements. No masks.
The 16-CGU writer gives 147/155 raw and 155/155 placed. Its
938-byte iterator differs despite equal size (first free field +394
versus +229). The same symbol stem matches in the replayed two-CGU
build only. No joint byte match claimed. The 16-CGU iterator
references two location records through external object symbols. Resolve
their absolute path relocations and compare the 95 path bytes and both
records. Shifted operands, truncation and a bit flip per byte fail.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0. From root:

~~~bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/prepare.sh"
d=$p/validator-row-cleanup
python3 -B "$d/check.py" >work/i3928/row3928
cmp "$d/offline.log" work/i3928/row3928
sha256sum -c "$d/MANIFEST.sha256"
~~~

Runtime logs: offline.log includes the digest of the byte-for-byte
replayed delegation-snapshot/offline.log with its 36 synthetic histories.
Only independently compiled Rust executed.

## Limits

The Rust slice is still 934 versus 308 bytes and snapshot 1261 versus
1277. The caller offsets are independent observations on each side.
No allocator, exception table or linked ELF equivalence. Both addresses
are registered. Suggest replacing the row comparison after review, with
no added coverage or gate. Next resolve the slice and snapshot references
in the existing alt-bridge-records build.
