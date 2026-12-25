# RE-010 #3919 Exchange spot entry selection

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base and reference ebefb9754e02d8d49b78df0e6c10a9740d1a62a0.
MIT. Existing Foundation search evidence retains rust-alloc licensing.
Tested src/node115-modify-window-admission/spot.rs SHA-256
48def1e99b2dc03baa8dd2958b0317c973aba8f797bc29106ad0822c1cd2fc9a.

## Reproduce

From repository root on Linux x86-64, versions in offline.log. Only
the local Rust probe executes. Both release builds use the crate lock.

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-spot
    cargo test --locked --offline --manifest-path src/node115-modify-window-admission/Cargo.toml -q
    bash "$p/run.sh" >work/spot-repeat
    cmp work/spot-repeat "$p/offline.log"
    bash "$p/../transfer-amount/run.sh" >work/amount-repeat
    cmp work/amount-repeat "$p/../transfer-amount/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: the prior producer accepted a supplied pair. Spot::pair
now selects that pair for amount::available from either representation.
Runtime logs: offline.log contains original ELF VAs, the focused caller
blocks within [0x5588940,0x5588d84), and complete search FDE
[0x45584b0,0x45585d1). The amount packet retains the entire caller.

After 0x4716cc0 and default selection, NEG at 0x5588ab8 distinguishes
0x8000000000000000 from a capacity. Only this sentinel enters the tree.
A null root at +8 misses. Height comes from +16. Each node compares
unsigned keys at +8 using count +0x16a. A greater query continues,
a smaller query descends via +0x170+8i if height permits. Equality reads
two qwords at +0x48+24i even at an internal node. Exhaustion selects
the last edge. This explains the negative 24-byte accumulator in RDI.

The other arm passes the map and token address to E8 at 0x5588b3f.
The callee searches a wrapped sequence split at capacity minus head.
Bit zero of AL indicates a miss. The caller checks RDX against length,
adds head, conditionally subtracts capacity once, then reads +8/+16
of a 32-byte entry through the pointer at +8. Both misses zero the
operands. The native tree and deque have different physical layouts.
The Rust projection uses logical rows in both cases.

## Implementation and comparison

Test results: eight crate tests and prior amount replay passed. Two
object builds, two executable builds and repeated spot logs matched.
The Rust search result, pair and final amount agree with the static
branch model for 9520 deque cases covering every head and length at
capacity 16, including insertion positions. The tree model uses native
offsets for 40 cases including internal hits, all three edges, null
roots and high keys. Ignoring head changes 2040 cases. Substituting
stride 32 in the tree changes four. Flipping a call displacement bit
resolves outside the expected helper.

Rechecked RE-001-node115-foundation-map-search/rebuilt.hex at decoded
offset 32911 against this call target. That existing integrated build
matches 289/289 bytes without masks, calls or external data. The new
standalone search object has a 291-byte symbol against 289 target bytes,
one extent mismatch. Full bytes and hashes retained. No alignment,
truncation, duplicate registration or new credit requested.

## Limits

Sorted unique keys, valid nodes and already resolved maps are assumed.
The fourth qword is opaque. The probe covers lookup through amount
selection, excluding map initialization, allocation, account lookup,
row balance internals and actual ledger mutation. No full gate claim.
Next trace the account lookup at 0x4716cc0 and its null fallback.
