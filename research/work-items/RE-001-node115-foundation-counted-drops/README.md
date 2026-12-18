# RE-001 #3906 | Which sender cleanups share a channel layout?

Foundation dependency glue, Linux x86-64 node #115, ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `b21e8892340bb27fb1fa952331a882cd707e02fa`.
This follows the 0x5a50500 sender pattern seen in the named launch work.
The allocation here covers shared Rust drop glue only. No credit for
consensus, replay or task logic, or for already registered helpers.

## Observations

The eight complete .text FDEs have the following exclusive ends. Each
xref is a decoded instruction reached by disassembling from the caller
FDE start. The 0x5a4bb03 edge is a jump. The others are calls.

| Start | End | Xref | Close | Channel finalizer | Raw equal | Outside fields |
|---|---|---|---|---|---|---|
| 0x4de74b0 | 0x4de759e | 0x4df695b | 0x581c340 | 0x5a8c3e0 | 207/238 | 206/206 |
| 0x51af5c0 | 0x51af6ae | 0x51c3ceb | 0x581c340 | 0x5a8c3e0 | 207/238 | 206/206 |
| 0x57d6fe0 | 0x57d70ce | 0x57e3663 | 0x581c340 | 0x5a8c3e0 | 216/238 | 206/206 |
| 0x5a3ba30 | 0x5a3bb0e | 0x5a70345 | 0x581c340 | 0x5a8c3e0 | 200/222 | 194/194 |
| 0x5a3d570 | 0x5a3d64e | 0x5a4bb03 | 0x581bfc0 | 0x5a8b510 | 201/222 | 194/194 |
| 0x5a59d10 | 0x5a59dee | 0x5a4baf0 | 0x581bfc0 | 0x5a8d5b0 | 200/222 | 194/194 |
| 0x5a5a300 | 0x5a5a3de | 0x5a70097 | 0x581be00 | 0x5a8d420 | 200/222 | 194/194 |
| 0x5b0a910 | 0x5b0a9fe | 0x5b229f3 | 0x581c340 | 0x5a8c3e0 | 213/238 | 206/206 |

All eight decrement the word at +0x1c8 through the first pointer. Only
the transition to zero calls close on +0x80. It then atomically sets bit
1 at +0x110. If the old value was zero it takes the pair at +0x100,
clears the state, and invokes the non-null waker through vtable +8.
The common exit releases the channel then the pointer at +8. The latter
uses 0x64e4ca8 or 0x64e6eb0, both resolving to 0x5a8c0f0. The 238-byte
form reloads the channel pointer and has two panic-in-cleanup calls.
The 222-byte form retains the pointer and has one.

The two releases in [node disabler](../RE-012-node115-node-disabler-poll/)
have distinct channel finalizers despite sharing close. The
[replay exit](../RE-017-node115-replay-exit-notification/) reaches a third
close specialization. Their block start-index offsets are 0x500 and
0xb00 respectively, versus 0x100 for the remaining five.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, pyelftools 0.33 and Capstone 5.0.7.
Run at repository root. The fetch is only needed for a cold Cargo cache.

```sh
d=research/work-items/RE-001-node115-foundation-counted-drops
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
python3 "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a3ba30 --stop-address=0x5a3bb0e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4de74b0 --stop-address=0x4de759e artifacts/node/115/hl-node
```

[Replay](replay.py) checks the MIT [RE-008 harness](../RE-008-node115-consensus-sender-arc-drop-bytes/)
manifest and reuses its Rust driver, graph and lockfile in work/. It
replaces only the upstream message declaration with each listed Rust
layout and a compile-time size check. Two passes rebuild both local
crates with cached dependencies, Tokio 1.53.1, tikv-jemallocator 0.6.0,
ThinLTO, overflow checks, four codegen units and retained linker relocations.
Each pair of linked files must be identical. No probe or capture runs.
All eight target intervals already have candidates in
`exact-copies-differing-callees.json` at b659f4b9ef. Replay checks unique
ownership, exact extents and target hashes. These alternate builds add
no registry entries. They test the distinct close and channel bindings
behind the common instruction shapes.

## Results and limits

Eight relocation-qualified FDEs, zero raw-equal, zero unmatched. They
cover 1,840 distinct target bytes with 1,644 raw equal and 1,600/1,600
equal outside 60 four-byte PLT32 and GOTPCREL fields (addend -4).
[windows.json](windows.json) binds each operand to its expected destination
and records the source symbol. [bodies.bin](bodies.bin) stores four
unmodified linked bodies once each. The verifier rejects overlapping
registrations, every single byte low-bit flip including displacements,
truncation and extension. [offline.log](offline.log) records CFI and
LSDA through the type table base, both equal for each pair. FDE placement,
CIE and personality identity remain open.

The stride hypotheses are 8, 40 and 88 bytes for 32-slot Tokio blocks.
All three compiled close helpers and the +8 finalizer agree outside their
own relocations. Both 40-byte message channel finalizers do too. This
diagnostic leaves their outgoing destinations unchecked. The 8-byte
channel finalizer is 164 vs 326 bytes, the 88-byte one 330 vs 109.
These mismatches exclude transitive identity. The witnesses do not
establish message types, waker targets, linked data or runtime behavior.
Foundation identity stays open. The [channel finalizer](../RE-001-node115-foundation-channel-finalize/)
separately tests the inlining at 0x5a8c3e0. Next follow the 88-byte
channel to the drop at 0x5a42870.
