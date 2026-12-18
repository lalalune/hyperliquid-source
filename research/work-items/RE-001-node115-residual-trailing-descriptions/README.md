# RE-001 #3929 — Perpetual and spot trailing-order descriptions

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8310eb9258. Two empty-attribution RE-001 residual-ledger-s3
rows. Orderbook, following the corresponding RE-006 descriptions.
No gate request.

## Observations

ELF virtual addresses, exclusive ends. comparison.json retains target
bytes, compiler hashes and raw differences, caller sites, destinations,
metadata links, exception tables and uncredited helpers.

| FDE | Parent and call | Source packet | Raw equal | Fixed equal |
| --- | --- | --- | --- | --- |
| 0x2d39480..0x2d39aca | 0x23ddd90 at 0x23ddf4f | RE-006-i3915-perp-rows | 1355/1610 | 1354/1354 |
| 0x2d39ad0..0x2d3a15b | 0x23e02c0 at 0x23e0568 | RE-006-i3915-trailing-text | 1395/1675 | 1395/1395 |

The first formatter references l1/src/perp_meta.rs at 163:38 and
287:28. The second references l1/src/spot_meta.rs at 590:25 and
1055:9. These Locations distinguish the markets independently of the
earlier formatter comparisons. See RE-010-node115-exchange-perp-stored-description
for the first parent. Both load above and below at 0x616c7d and
0x616c78 and the same 2048-byte scaling table at 0x5ed748. Their
string adapters at 0x24a7c50 and 0x2cefcb0 both use 0x64df720.

The writer vtable at 0x64512e0 contains size 24, alignment 8 and four
relative pointers to 0x2df70d0, 0x2cefa50, 0x2cef940 and 0x2dd34d0.
The last function references that very table again. The earlier
0x5a20e80 path used a second table for this edge. Its separate
drop and write implementations agree at the same three local endpoints
here. The Debug table at 0x6451a00 contains a null drop, size zero,
alignment one and 0x2cef920. Eleven supporting comparisons describe
eight distinct targets. None gets credit.

## Inference and comparison

The RE-006 models format activation, retracement and best conditions
using market metadata. Matching them and checking the selected market
Locations supports the orderbook allocation. This does not assign the
exchange parents. Each reference verifier rebuilds its own Rust
projection twice and checks unplaced.bin. bodies.bin concatenates just
the two compiler sections at input offsets 4102 and zero. The peer
placements 0x5a20830 and 0x5a20e80 receive no additional credit.

Two relocation-qualified bodies, zero raw equal. Only the 64 and 70
four-byte compiler PC32, PLT32 and GOTPCREL fields with addend -4 are
excluded. check.py binds changed destinations explicitly, retaining
the reference bindings for the other roles. It checks all bytes after
placement, shared scalar and literal contents, writer and Debug slots,
CIE, FDE size, range, augmentation and CFI apart from the CIE link,
initial PC and LSDA pointer. Both LSDAs match over 96 and 108 bytes.
Each single-bit mutation, shortened or extended body and altered
displacement fails full equality. Altered displacements alone survive
the masked comparison.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
Python 3.12, Capstone 5 and pyelftools. The two existing probes use
edition 2024, checked overflow, O3, PIE amount rlib, PIC staticlib,
ThinLTO, four units and saved objects. Only independent Rust tests run.
Ten tests cover layouts, sentinels, rounding, scaling and invalid
metadata. build.sh checks their source manifests and both replay logs.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-trailing-descriptions
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh"
    python3 "$p/check.py" | diff -u "$p/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Use --register on check.py before make catalogue for initial registration.

## Remaining gaps

The market Locations bind by role, with different projection file names
and line numbers. No original source naming, parent, allocator, reserve,
core panic, transitive vtable, whole-ELF or runtime equivalence claim.
Next compare the spot row producer's cleanup at 0x23e02c0.
