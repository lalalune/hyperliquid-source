# RE-007 #3916 · connected ADL entry destruction on #115

Linux x86-64, base 989d665b6bf56d0d1cff0bdaa12b744fb720b766.
Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Change and prior evidence

The only original Rust unit in src/node115-risk-adl-slice-drop is src/lib.rs.
Its repr(C) Entry delegates Drop to external entry_drop. Its core slice
loop handles zero length and walks 648-byte entries. Its unit test supplies
an observer. There are no Cargo dependencies. This change supplies the
independently authored ABI implementation in src/cleanup.rs and links it
through tests/connected.rs. The integration executable replaces only
_rjem_sdallocx with an observer. The standalone library still expects a
link provider. This preserves the prior packet's source and manifest pins.
The other changes are this replay, log, description and manifest.

On the tested base, byte-coverage.json records the risk-associated rust-core
loop as 56/60 raw and node115-xcopy-3d96a20 as 185/185 with 16 placed
operand bytes from the S185 comparison. Neither connects the Rust observer
boundary to the four releases. No new registration candidate or gate change.
The outer FDE has no row starting there. The seed search gave no direct
hex match for these three starts. See RE-007-node115-risk-adl-slice-drop,
RE-007-node115-risk-upper-cleanup-closure and
RE-007-node115-adl-multiuser-ranking-boundary for prior scope.

## Static observations and interpretation

Replay reads .eh_frame extents and decodes from the caller start. Inside
0x446c200, 0x44713b0 calls 0x3da3bd0 with rsp+0x70. The subsequent nonzero
path uses a separate stack word at +0x110 times 648 and r14 for another
allocator call. No assumption about aliasing these values is needed.
At 0x3da3bf3 the loop calls 0x3d96a20. The helper has the following order.

| capacity byte offset | pointer byte offset | suppress if low u32 equals 2 |
|---|---|---|
|184|192|none|
|88|96|+48|
|472|480|none|
|376|384|+336|

NEG sets OF for the signed minimum and clears CF for zero, so JO and
JAE skip exactly those two bit patterns. Later pairs use CMP and TEST.
The verifier checks the branch destinations, loads, size shifts, zero
flags, three calls and final tail jump including both epilogues. All four
RIP-relative edges reach 0x64df4a0. Its R_X86_64_RELATIVE addend is
0x635de30. The peer RE-002-node115-jemalloc-source-link record binds that
165-byte FDE by digest to _rjem_sdallocx. Capacity and ownership names
are inferences from size = word << 5 and this helper. The original types,
sentinel meaning, outer caller logic, unwind behavior, indirect callers and
real allocator execution remain open. Only static node data was used.

## Evidence

Change types: non-ui

Test results: From the repository root run

```sh
p=research/work-items/RE-007-node115-new23-risk-523-proof
python3 "$p/verify.py" >work/523-replay.log
cmp "$p/offline.log" work/523-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 research/work-items/RE-007-node115-risk-adl-slice-drop/verify.py
```

Runtime logs: offline.log captures verifier stdout with WORK substituted
for temporary build paths. Cargo progress is on stderr. Exact offline
commands, versions, object hex and ELF RELA fields are in the log.
The prior replay passed two clean builds and six controls. make doctor
passed. make verify failed on an unrelated packet digest for
src/node115-frame-stream/src/lib.rs on this base and previously on
src/node115-agent-erase-state/nonce.rs at f9da05f51b. An intermediate
feature edit broke the old Cargo.toml pin and was discarded. No full suite
or hosted CI claim.

Proof of change: Both Rust tests pass. The new test exercises empty then
1,024 entries covering four capacity choices per slot and both tags with
nonzero upper halves. Synthetic pointer tokens are never dereferenced.
All 1,536 ordered pointer, size and flag tuples agree with the oracle
derived from the decoded blocks. Three independent in-memory corruptions
of the target input fail at the overflow edge, tag immediate and tail slot.
The captured file and compiler output are unchanged.

The loop differs only at offsets 36–39 (PLT32 entry_drop, addend -4).
The independently built static helper uses four PLT32 references and a
different branch layout. Only 13 positions agree across the first 185
bytes and 22 extra bytes remain. No helper mask, byte identity, production
link or first-party risk credit is claimed.
