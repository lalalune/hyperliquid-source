# RE-006 #3915 · node #115 tag 6 and the u32 twin

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Boat worker nested-orderbook-036. Tested parent b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e.
Packet only. verify.py builds the u32 probe and verifies the dispatch and placements.
offline.log retains compiler hex, ELF RELA, paths, controls and comparisons.
MANIFEST.sha256 covers those files and this note. No registry or gate edits.

## Observed linkage

The child at src/node115-priority-three/u32-twin-search is a safe logical
projection. Its 146-byte search is already registered. The six direct calls
were counted in RE-006-node115-u32-twin-search. RE-007-node115-margin-search-users
established the pair loads and membership checks but left their action open.
This proof connects the three small callers upstream through the length checks.

Dispatcher | signed table | entry 6 destination | length guard | pair consumer | iterator | twin call
---|---|---|---|---|---|---
2c47660 | 60a848 | 2c4966e | 24a47c0 | 2c440c0 | 2445350 | 2c4437a
55aca20 | 926ca8 | 55aea2e | 57c7e10 | 55a5f10 | 51dcbd0 | 55a61ca
55b2720 | 92733c | 55b472e | 57c7e10 | 55a6750 | 51dcbd0 | 55a6a0a

Hex VAs. Both reload sites per dispatcher index signed dwords by the byte
at [r10], relative to the table. The arm copies 32 bytes from +8 through
rsp+450. Only the 0x1a2 result falls through to copy the returned 32 bytes
into rsp+470 and pass that address in rdx. The pair loop loads r12d from
a 32-byte row +0x18 or node +0x110 + 4*index. This second stride distinguishes
u32 from the older u64 stand-in. At the membership guard, IDs below 50 skip
the lookup. On the tree branch with nonnull root, rcx points to the saved
dword read at 0x35bf503. The consumer tests the cursor flag for zero.

I infer SetMarginTableIds from the tag mapping in
RE-010-node115-dex-disable-precedence/authorization-emulation. This is a
margin configuration use of the assigned search. No price priority, trading
action execution, full authorization path or wire decoder is established.
The verifier checks selected CFG edges and data transfers within indexed
extents cross-checked against actual .eh_frame PC-relative starts and sizes.

## Placement and limits

Rebuild the MIT RE-010-i3912-action-wire-len-guards-wave1 inline probe with
String/u32 in place of String/u64, including its two fixture casts. The
locked Cargo inputs and release profile stay unchanged. This is a layout
experiment, separate from production Rust. The two guard FDEs each have
four GOTPCREL fields bound by the unique RELATIVE slot for the prior
sdallocx anchor 0x635de30. Predict both PLT32 fields from the iterator
called at pair+0x148 and corroborated by four more calls in that consumer.
This relies on the same map using the same iterator within each codegen
group. The symbols alone cannot select a clone. Compare S+A-P to each
field and every remaining byte directly. No guard operand supplies a
placement, no binary is modified and no guard bytes are masked.

Coordinator candidates for existing action-wire rows 24a47c0 and 57c7e10
are 517 to 525 equal bytes each, four resolved calls total. Swapping the
two helpers recreates all eight differing offsets per guard. Replacing
the tag 6 table entry with entry 7 in a private data copy fails the guard edge.

Both helper FDEs match the independent RE-002-node115-wave20-mono-link
linked-code.bin slices 938/938. The local u32 iterator has different branch
ordering and fails its own comparison with 781 differing bytes per copy
after allocator placement and 16 deferred panic relocation bytes. This
result is limited to guard placement, with no new helper or unwind credit.

## Offline replay

Python 3, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0 x86_64 Linux.
Only the independent Rust tests run. The verifier invokes cargo +1.95.0
rustc and test with -j2 --offline --locked --release --bin inline_guards
and -Csave-temps for rustc. Use a fresh work/036build for a cold build.

```sh
D=research/work-items/RE-006-node115-nested-orderbook-036-proof
python3 -B "$D/verify.py" >work/036replay
cmp "$D/offline.log" work/036replay
(cd "$D" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-priority-three/u32-twin-search/Cargo.toml --target-dir work/036child
```

Initial checkout 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db passed make doctor.
After the first shell timeout, make verify passed imported-file verification
then failed in tools/verify_packets.py with
`Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
Isolated checks above were repeated on the tested parent. No full suite claim.
