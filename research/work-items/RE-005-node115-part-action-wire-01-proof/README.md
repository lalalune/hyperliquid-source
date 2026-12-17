# RE-005 #3912 · Native startFeeTrial in action-wire

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf plus the accompanying
string_record.rs change. The assigned crate matches the base tree at
origin/main b7afab26968638c5f50e58fd5f8796fe725a398a before edits.
Boat sync reported missing object 82f5d4e3a23ea8bd5bbc52d02582083a94a23bf5
and refused to merge. No history repair attempted.

Which fields reach the inline delayed writer for tag 0xbd? The crate has
no Cargo dependencies. delayed.rs slices the action and dispatches through
record.rs (only 0xc3 and 0xc4) then string_record.rs. The new branch uses
the existing checked snapshot resolver and lib.rs field and string writers.
This adds the native adapter for an existing serializer. The catalogue
already lists node115-alt-action-serialize-24096e0. No new identity window,
normalization, gate or registration requested.

## Observations

offline.log retains instruction bytes and Capstone x86-64 Intel disassembly.
ELF VAs use file offsets VA minus 4096 in .text and VA in .rodata and
.eh_frame. The verifier decodes four PC-relative FDEs and checks their
disassembly extents. It follows selected branches, without claiming a
complete CFG. At 0x2755d03 the input advances by 16. The call at
0x2755d56 reaches 0x2bcbbf0. The 64-bit tag minus 0x86 selects signed
table slot 0x6096b8 relative to 0x6095dc. The arm at 0x2bce074 skips
eight bytes and passes type and startFeeTrial through stack descriptors
to 0x24096e0 at 0x2bce0d9.

The writer saves the body in r15. Flag +0x1b selects 0x85 or 0x95 by
XOR, shift and OR. Five conditional jumps skip only keys. Two overlapping
stores each form perpAddBaseRate and spotAddBaseRate. The second key
uses 16 bytes at 0x5ed4b7 plus 0x65, the fourth uses 17 at 0x5ed4d7.
Pointer/length pairs relative to the action are 16/24, 40/48, 64/72
and 88/96. All four values go to 0x25e8bf0, whose length comparisons
select fixstr, str8, str16 and str32.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on base (analysis ready,
exact rebuild incomplete, 39 imports and 9658 manifests verified).
before.log records the new test run with the implementation absent
(append fee_trial to the cargo test command below). It returned None.
tests.log records 49 passing tests after implementation. Run from root.

~~~sh
p=research/work-items/RE-005-node115-part-action-wire-01-proof
s=src/node115-signed-action-four-field
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/part-action-wire-01/target
cargo +1.95.0 test --locked --offline --manifest-path $s/Cargo.toml
rustfmt +1.95.0 --edition 2021 --check $s/src/string_record.rs $p/probe.rs
python3 $p/verify.py >work/part-action-wire-01/replay.log
cmp $p/offline.log work/part-action-wire-01/replay.log
(cd $p && sha256sum -c MANIFEST.sha256)
~~~

Proof of change: the inferred layout is four consecutive string descriptors
after the tag. The adapter needs 104 initialized bytes through the last
length, independent of native allocation size. The unit test rejects all
104 shorter inputs and a high tag bit. The verifier independently packs
the extracted strings with Python msgpack, using reversed snapshot storage
and the outer shape from RE-005-node115-delayed-action-wire. Each fixture
compares the concatenation of prefixed action and delayed envelope in
map then array mode. Four individual pointer mutations must yield no
output in either mode or entry point.

Runtime logs: offline.log includes versions, first output hex and hashes
for all three comparisons. Only independently built Rust runs. Snapshot
rejection is adapter policy. No captured execution, fee semantics,
native allocation failures or compiler identity inferred. The borrowed
writer at 0x2bce570 remains to be checked separately for this tag.
cdd604b2aa28cd7aa5aa6ad96b2cb3184240250d4c888abd0d724d71a85966b4  src/node115-signed-action-four-field/src/string_record.rs
