# RE-001 #3914: pending-removal leaf/internal route closure

Component allocation: l1-shared; implementation owner: rust-alloc dependency.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10 snapshot).
Static inspection and independent Rust tests only. No captured execution,
networking, byte transplantation, registry or gate change.

## New proof and overlap

The pending expiry iterator at `0x39139b0..0x3913c00` calls
`0x35bcbf0..0x35bce8d` at `0x3913bc0`. The complete 669-byte helper
has exactly two direct calls, at `0x35bcd13` and `0x35bcdfd`.
Both resolve to `0x35aad30..0x35ab4da`, the 1,962-byte
`remove_leaf_kv` specialization. This packet binds both edges to the
actual linked Rust callee and validates their real relocation equations.
It closes the previously masked pair, not transitive tree-removal identity.

Overlap review: the ThinLTO wave4 census already registers `0x35bcbf0`
as rust-alloc, masking offsets 292 and 526 without endpoint checks.
The low-pending-prune packet identifies its 669-byte diagnostic match
but leaves both calls open. The sysroot-imports-link packet already
registers the leaf callee. Neither function is a new byte window here.
The seed catalogue contains no inferred address seeds. The evidence adds
caller-specific linkage and boundary controls, with zero additional byte credit.

Drift priority: prior worker commit `15b07acee0968857b7b1e6531f6d3c0a031cb345`
contains a lower-bound packet absent from this coordinator snapshot.
Its ELF reader, allocator shim and Address source hashes still match.
`prior-records.json` and `prior-offline.log` preserve the original raw
measurements verbatim. They are historical, not this run's output.
The probe and three original tests are reused from that MIT-authored commit;
the fourth test and the removal-route verifier are new. This packet does
not re-credit or claim to replay the old lower-bound result.

## Observations and interpretation

Coordinates are original ELF VAs; records.json includes file offset, FDE/CIE
records, body hashes, all local branch destinations, actual linker rows and
raw source body. observations.asm is the complete 669-byte disassembly.
Boundaries come from `.eh_frame` and the source STT_FUNC, not seeds.
The helper and leaf FDEs have no LSDA; no CIE identity claim is made.

The input handle at RSI is (node pointer, height, index), each eight bytes.
Zero height takes the direct leaf path. Nonzero height loads the child at
`node + 0x170 + index*8`, then follows rightmost children using the u16
count at `+0x16a`, descending to the predecessor leaf. It removes the final
key there, climbs using parent pointer `+0x160` and parent index `+0x168`
until it finds the internal key, then exchanges the full 32-byte key.
It tracks the next edge by descending through leftmost children; at leaf
height it increments the edge index. Output is a 32-byte removed key and
three eight-byte handle words at +32, +40 and +48. The output height is zero.

These instructions establish traversal and layout. Names such as pending
owner/address/deadline derive from the separately reconstructed caller and
its 20-byte Address plus 12-byte timestamp specialization; private Rust
names and original generic source grouping remain inferred.

## Comparison and replay

From repository root, no required arguments:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-pending-remove-route/replay.py
(cd research/work-items/RE-001-i3914-l1-shared-ownership-pending-remove-route && sha256sum -c MANIFEST.sha256)
```

Needs Python, Capstone, pyelftools, installed rustc 1.95.0 and the repository's
vendored dependencies. Cargo runs offline/locked with at most two jobs,
opt-level 3, overflow checks, ThinLTO and `--emit-relocs`. Two fresh builds
in ignored work/ use an empty Cargo home. Only the Rust test executable runs.
All 661 non-relocation bytes match across the full 669-byte helper. The only
masks are the two four-byte PLT32 fields, each checked against its callee.
The linked source uses `.text` STT_SECTION symbols with real positive addends:
`symbol_va + addend = leaf_va - 4`; no fabricated -4 addend is substituted.
The initial overly restrictive verifier failure is retained separately.

The leaf comparison matches 1,870/1,870 non-relocation bytes of 1,962,
with 23 relocation fields (92 bytes) still unclosed by this packet.
That is a diagnostic match, not complete callee identity. Those actual
relocations are retained rather than silently accepted as resolved.

Four Rust tests compare collection behavior to sorted/deduplicated Vec
oracles: inclusive/exclusive/unbounded ranges, all 20 address-byte positions,
high-bit bytes, timestamp extrema and nanosecond boundaries, duplicate
removals, stable owner compaction, and idempotence. The new test performs
nine successive extraction rounds across 15 sizes from zero through 4,096
and three insertion orders, checking both removed keys and surviving order.
These tests exercise only compiled Rust collections; binary comparison
connects the specific helper to #115. They do not execute target instructions.

Corruption checks mutate every byte of each complete helper body, including
the call fields, plus truncated/extended bodies, shifted coordinates, wrong
callee, missing/duplicate/extra relocations, relocation kind/width/addend,
and section-symbol metadata. Global artifact hashing is bypassed only for
these in-memory controls. Ordinary replay checks the full artifact digest.

## Validation and limits

Exact results are in offline.log and validation.txt. `make doctor` passed;
`make verify` failed on the pre-existing packet digest mismatch for
`src/clearinghouse/src/margin_tiers.rs`. It is not bypassed or repaired here.
`make reproduce` passed for both retained inventories. Full suite/catalogue
remain assigned to the coordinator; no success is claimed for them.

Valid Rust collection invariants, initialized handles and successful
allocation are assumptions. Invalid handles are outside this model's
contract. Boundary fixtures do not prove every internal tree shape or
unrolled high-depth traversal. Leaf redistribution/merge callees, allocator
internals, unwind closure, other/indirect callers, and whole-component/ELF
identity remain open. Next resolve the leaf helper's 23 relocation fields
against its merge/steal helpers and panic/import data without masking them.
