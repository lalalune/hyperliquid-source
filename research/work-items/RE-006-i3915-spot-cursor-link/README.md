# RE-006 #3915 · Which cleanup runs on a failed spot refetch?

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8601f56194. Static comparison. All ranges are half-open ELF VAs.

## Evidence

| Modify caller | Perp cursor | Spot cursor | Inlined lookup in cancel | Journal flush |
|---|---|---|---|---|
| 0x555f0d0 | 0x55e9dd0 | 0x5af0640..0x5af06ca | 0x5573680 | 0x593be40 |
| 0x555d440 | 0x55e9f00 | 0x5af06d0..0x5af075a | 0x5573bb0 | 0x593cad0 |

Each [modify](../RE-006-node115-modify-cancel-replace/README.md)
body calls the perp fetch at +0x1ce and +0xbbc, then the spot fetch at
+0x13f4 in address order. The two calls at +0x1257 and +0x161a reach the
same flush as the cancellation at +0xf0. These are static edges across
different branches. The cancellation witnesses check the same vector
length and use the same pointer as their corresponding spot fetch.

The spot fetch compares RSI unsigned at +0x20 against the count in
RDX+0x4658 or +0x3ae8. An index below the count selects the pointer at
+0x4650 or +0x3ae0 plus 288 times the index. The output contains the
words 0, 8, 0, the selected address and the original state pointer in
that order. The failing branch passes the Location at 0x64b6660,
l1/src/books.rs line 19 column 47, to the Option panic path.
The two layouts differ by 0xb70, also observed in the paired
[perp cursors](../RE-006-i3915-perp-cursor-link/README.md).

## Rebuild and binding

[spot.rs](spot.rs) independently models both fetches. The allocator
adapter is from the MIT [snapshot sweeps](../RE-006-i3915-user-snapshot-sweeps/sweep.rs).
The initial probe using the fde-rebuild packet's OuterDiff2c8 and
SpotEv2c8 reproduced the fetches, but generated 260 bytes of vector
cleanup against 194. An out-of-line drop on a 712-byte aligned-to-eight
element and the prefixed allocator reproduce the cleanup as well.
Only the scratch vector cleanup constrains that stride here. The pending
vector's nominal type and its identity with the scratch type remain
assumptions. The Rust element release is an unresolved interface.

Both 138-byte functions reproduce the raw object hashes registered by
[wave 20](../RE-004-node115-wave20-fp-l1-census/README.md). Each has
122 equal bytes before binding and 138 afterwards. The five fields use
the following independent instructions in each cancellation FDE.

| Field | Witness instruction offset | Destination |
|---|---|---|
| +0x63 | +0x134 | 0x64b6660 Location |
| +0x69 | +0x13b | 0x64df830 Option unwrap GOT |
| +0x78 | +0x175 | 0x5949320 vector cleanup |
| +0x80 | +0x17d | 0x63f0a50 unwind resume |
| +0x86 | +0x182 | 0x64df4c0 cleanup panic GOT |

The alternative cleanup at cancellation +0x160 reaches 0x56265a0.
Both cleanup instances share a [foundation object](../RE-001-node115-foundation-vec-drop-variants/README.md).
The verifier uses the six references of 0x56265a0 to place the newly
compiled Rust vector cleanup at 0x5949320..0x59493e2, improving 176/194
to 194/194. Both element calls reach 0x5b0f5c0. The normal path jumps
through 0x64df4a0 and the exceptional path calls through that same slot.
Substituting 0x56265a0 for 0x5949320 breaks both cursor comparisons.

All placements use target-assisted signed S+A-P, four-byte fields,
addend -4 and no masks. No replacement field comes from the measured
body. The Location binding uses the target witness, without claiming
the local model's source path matches. [records.json](records.json)
preserves the unplaced relocations, destinations, differences, object
unwind bytes and hashes. Both cursor CIEs, FDEs and LSDAs match over
32/40/24 bytes after placing the personality, CIE, initial PC and LSDA
references. The medium object's last FDE carries four extra trailing
zeros, verified and removed with a length adjustment. The vector cleanup
matches over 32/104/28 bytes without that adjustment.

## Reproduce

On Linux x86-64 from the repository root with taskset and the tool
versions in [offline.log](offline.log), run

    p=research/work-items/RE-006-i3915-spot-cursor-link
    mkdir -p work
    rustfmt +1.95.0 --edition 2024 --check "$p/spot.rs"
    python3 "$p/verify.py" >work/spot-cursor.log
    diff -u "$p/offline.log" work/spot-cursor.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The verifier runs two fresh builds under work/ using the exact rustc
commands in build(). Only the Rust boundary tests run, covering empty,
first, last, one past and usize::MAX for both layouts. It rejects a bit
flip in each of 470 bytes, 16 shifted destinations, three shifted VAs,
three truncations, swapped layouts and the other cleanup copy. Initial
recording used --write. Use --register and make catalogue to replace
the two existing entries, retaining their prior candidates.

No new extent, dependency or gate credit. The runtime targets, element
implementation, complete journal semantics, other data, vtables and
whole-component identity remain open. Next compare the 949-byte element
release at 0x5b0f5c0 against the spot journal consumer.
