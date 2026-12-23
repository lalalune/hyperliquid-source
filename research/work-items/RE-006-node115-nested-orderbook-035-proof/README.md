# RE-006 #3915 | Book set membership before insertion

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0010df541247368a9c7a766b44da5b31c066b551`. All changes are local to this packet.

The child at `src/node115-priority-three/sorted-set-read/Cargo.toml` is a
standalone projection. The parent manifest declares no dependency on it.
Its pure contains result corresponds to **membership before the call**.
Treating the native call as read-only loses a book update on a miss.

## Prior evidence and scope

RE-006-node115-sorted-set-read-side stops at the miss helper and calls it
unrelated to set operations. RE-010-node115-exchange-{perp,spot}-append
already identify the slot and model the set addition. The catalogue already
lists BTreeMap insert and VacantEntry insert_entry comparisons. This packet
connects those boundaries through the actual miss record, cursor, suffix
shift and both count writes. No new FDE membership or byte credit is requested.
The separate find at 0x51d1a80 is outside this correction.

## Observations

* At 0x23eeb82 and 0x23f3c13 the respective lookup results in RAX are
  advanced by 0x40 into RDI. RSI receives R13 or R14. Calls at 0x23eeb94
  and 0x23f3c25 target 0x243d260. Both following instructions replace EAX.
* At 0x243d295 the unsigned comparison uses index -1 initially and displacement
  0x10, giving first key +8. Greater advances the scan, equal returns AL=1,
  smaller selects the current gap. Exhaustion selects count. Height borrow
  ends descent, otherwise +0x68 indexes a child. Miss passes stack fields
  (handle, key, node, zero, gap) by RSI at 0x243d2fd. Empty root clears
  node and leaves the gap unspecified. After the helper AL=0.
* At 0x26d4b6f the node field selects the arm. Null skips the gap, requests
  0x68 bytes through an indirect call and on success initializes parent and
  count, publishes root and height zero, then sets count one and key at +8.
  Non-null copies the last three fields into a cursor, passes its address
  in RSI and key in RDX to 0x1c9a1d0. Both normal paths increment
  [handle+0x10] at 0x26d4c00, hence [lookup result+0x50].
* For count n below 11, the cursor supplies node and gap i. If i+1 <= n,
  0x1c9a21d moves 8*(n-i) bytes from node+8+8*i to the next slot.
  The RIP slot 0x64df568 resolves to memmove. Append skips the shift.
  0x1c9a22e and 0x1c9a233 write the key and n+1. The jump to 0x1c9a81a
  returns the cursor via the output buffer. A full leaf instead branches
  to 0x1c9a240 after the hit case has already been excluded.

## Evidence

Change types: non-ui

Test results: From the repository root run `make doctor`, `make verify` and
`bash research/work-items/RE-006-node115-nested-orderbook-035-proof/check.sh`.
The script checks the manifest, replays and diffs the static export, pins the
child source and builds only independent Rust with rustc +1.95.0.
Two tests cover 66 original hits, 66 successful gaps with repeat probes,
12 full misses and three invalid layouts.

Proof of change: [Static verifier](verify.py) parses five actual .eh_frame
records at the FDE index coordinates and decodes complete ranges with Capstone
x86-64 Intel syntax. Direct branches alone failed to reach both callers.
The replay includes signed relative table entry zero at six dispatches.
Calls fall through for structural reachability. This establishes CFG paths,
without proving feasible input tags or exhaustive caller coverage. The selected
operand listings are compared without masks. Three mutated in-memory inputs
are decoded again below the digest check and must fail at their changed sites.

Runtime logs: [Offline output](offline.log) from
`python3 research/work-items/RE-006-node115-nested-orderbook-035-proof/verify.py`
includes tool versions, selected instructions, import and negative results.

## Inferences and limits

The key's slot meaning and perp/spot labels rely on the append packets.
[Leaf model](leaf.rs) is a packet-only adapter for valid empty or single-leaf
sets on normal return. Vec length represents both counts in this case.
The invalid-layout errors and NeedsSplit stop are adapter choices. Internal
descent, split handling, allocation failure, native ABI equivalence and
end-to-end lifecycle behavior remain outside its tests. No captured execution,
shared Rust changes, gate updates or binary match claims.
