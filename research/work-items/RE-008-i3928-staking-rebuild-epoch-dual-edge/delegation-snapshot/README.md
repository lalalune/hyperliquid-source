# RE-008 #3928 Delegation storage during validator snapshots

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 79f2cc29381360b9d97c177fd8fb468c1dde7503. MIT offline Rust probe.

## Evidence

Change types: non-ui

Proof of change: the paired writer used a 32-byte key and unit value for
the innermost map. That preserved the ring stride but produced a 368-byte
leaf and a 464-byte internal node in history-ownership. The target at
0x3934d02 and 0x3934e9a uses 320 and 416. At 0x3934da9 the length load
is at +318. The small arm scales capacity by 32 at 0x452be96. The large
arm calls 0x3905690 at 0x452bec6. Static ELF VAs and actual FDE ranges,
instructions, object and target bytes are in offline.log.

Use a 20-byte key and u64 value in the generated Rust Validator and both
iterator consumers. This follows the User and Wei interpretation in
RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs (staking).
The destructor alone cannot establish the semantic names or key order.
The Rust tuple occupies 32 bytes while the B-tree stores keys and values
separately. The new map destructor emits all three measured constants.

Test results: two identical two-CGU builds. All three consuming iterators
match in one writer archive, 906/938 each raw, 2814/2814 total after 24
signed S-4-P placements. No masks. History at 0x3906900 and validators
at 0x3909890 retain their earlier matches. Delegations at 0x3905690
require the first two GOT fields at +229 and +298, versus +233 and +302
in the old build. Wrong levels fail by offsets or bytes. Each byte flip,
shifted destination and truncation fails. Both panic records, their paths
and GOT resolutions are checked through history-iterator.

Runtime logs: offline.log includes generated Rust hashes, commands, and
36 synthetic histories in cases.rs. These exercise early rounds, initial
three-validator activation, same-period rejection and rollover with both
tree and ring storage. Destroying live membership preserves each archived
amount and signer. Only independently built Rust ran. The transition
expectations use the matched writer and sibling active-round evidence.
Fixture outcomes alone do not establish clone or insert equivalence.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 and the sibling locked offline jemalloc build.

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/prepare.sh"
p=$d/delegation-snapshot
python3 -B "$p/check.py" >work/i3928/ds
cmp "$p/offline.log" work/i3928/ds
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Limits

The separate 16-CGU writer and four-CGU reader replay retains the four
prior matches (3238/3238 placed). The two-CGU measurement covers iterators
only. The insert edges select 1049/1065 and 1261/1277 byte destructor
candidates at 0x3934c80 and 0x38f6d60. Both remain unmatched. No linked
ELF, unwind or allocator closure. All iterator VAs already registered as
node115-w20-sysroot-mono entries. No registration or milestone request.
Next isolate the differing loop branches in the validator tree drop.
