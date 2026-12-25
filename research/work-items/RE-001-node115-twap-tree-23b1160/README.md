# RE-001 #3906 · TWAP tree collection at 0x23b1160

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation dependency rust-alloc. Static analysis only. The reference
is the [parent packet](../RE-001-node115-twap-collector-2dafe60/MANIFEST.sha256)
as of tree `4e9076db7ec5cd085cf276ccc0fc15ce0b4247ff`.
The Rust inputs main.rs and rows.rs have SHA-256
`e9c17f93458160b90928218ecd87d305f46212204c9c831c08636b1f9c4a3b5e`
and `c604105d24a348eda218fb7fa93e742ec6abc9be9e7659ba1864979b9382c776`.

## Observations

The [TWAP collector](../RE-001-node115-twap-collector-2dafe60/)
[0x2dafe60, 0x2daff6f) transfers its vector iterator to the complete
FDE [0x23b1160, 0x23b12d2) by a direct call at 0x2dafec6. The caller
reaches this path above 64 retained rows. check.py checks the caller
digest and decodes the call independently.

The callee collects the vector via 0x22c5c60, checks zero and one,
and sorts lengths 2 through 20 via 0x26c8c40. At 21 and above the
call at 0x23b12b0 uses slot 0x64e5710, relocated to 0x4f3e060.
Allocation at 0x23b11b6 requests 0x590 bytes. The stores clear the
first word and the halfword at +0x58a. The shift at 0x23b11ec
multiplies row count by 128 before 0x1d1e010 fills the tree.
The empty case stores a null root and zero length, then releases
any nonzero capacity with the same shift at 0x23b1261. On sort
unwind 0x23b12c5 calls 0x243a630 before resuming at 0x23b12cd.

## Comparison

The earlier TWAP probe's tree helper measures 369 bytes. Its direct
driftsort call at +0x150 has a PLT32 field. Adding another consumer
of the same Vec iterator in the upstream crate produces a six-byte
indirect call there with GOTPCREL. The model retains the earlier
128-byte row and uses the Rust standard library BTreeMap collector.
This explains one possible build configuration. Nominal types and
the original crate split remain unknown. The new build does not
reproduce the parent and its placement receives no further credit.

Two offline builds agree on the full STT_FUNC. [comparison.json](comparison.json)
records unmodified target bytes, compiler symbol and hashes, all nine
four-byte relocation fields (addend -4), their destinations and four
resolved slots. [body.bin](body.bin) is compiler text. 336/370 bytes
agree raw and 334/334 outside fields. Normalized CIE, CFA instructions
and all 26 LSDA bytes agree. Reject shifts ±1, truncation, extension,
the direct call control and a bit flip at each byte including each
displacement. [offline.log](offline.log) retains the output.

The five emitted Rust helpers agree outside their respective relocation
fields and have equal normalized frames. The bulk fill operands are checked below.
No additional twin or first-party window credit here. Allocator and resume
implementations, transitive data and unwind placement, and whole-component
identity remain open. No vtable call observed in this body.

Both verifiers scan 135,313 parsed FDEs for twins, comparing unmodified
compiler text under the same relocation masks. Only 0x23b1160 qualifies
among 61 extents of 370 bytes. The 3,134-byte extent at 0x1d1e010 is
unique by length. This does not exclude copies lacking unwind records.
No gate change. Next compare the slice cleanup at 0x2315b70 called
by the related address-keyed collector at 0x23b5a10.

## Reproduce

Use Python 3.12 with Capstone 5, rustc 1.95.0, edition 2024, eight
ThinLTO units, inline threshold 250 and overflow checks. build.sh uses
the previous packet's MIT source, appends the two small callers only
for the positive case and disables linking. Start with fresh paths.

```sh
d=research/work-items/RE-001-node115-twap-tree-23b1160
for i in a b; do bash "$d/build.sh" work/tw-tree-$i; done
python3 -B "$d/check.py" work/tw-tree-{a,b} | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append --write to regenerate the body and comparison or --check-prior
to verify the extent and both hashes against the existing tree-word120 window.

## Direct child at 0x1d1e010

[bulk.py](bulk.py) follows the direct call at 0x23b122b from the
compared collector to [0x1d1e010, 0x1d1ec4e). This second distinct
STT_FUNC and FDE cover the rust-alloc bulk_push operation. The loads
at 0x1d1e050 and 0x1d1e311 read a 16-bit count at node +0x58a.
0x1d1e319 compares it with 11. 0x1d1e437 requests 0x5f0 bytes for
an internal node and 0x1d1e490 requests 0x590 for a leaf. The 96-byte
difference is consistent with twelve eight-byte child pointers.

Two builds yield [bulk.bin](bulk.bin). [bulk.json](bulk.json)
records 3,014/3,134 raw and 3,014/3,014 outside 30 four-byte operands,
each with addend -4. The two PLT32 targets are the 157-byte iterator
cleanup at 0x1c57510 and unwind resume at 0x63f0a50. The 21 GOTPCREL
operands resolve to copy, move, allocation, deallocation and panic
helpers. The seven PC32 operands reference three assertions and four
24-byte locations. Both copies of each payload agree byte-for-byte.
The four relocated filename pointers resolve to 0x4344f8. Each
object agrees with the target on the compiler path through
alloc/src/collections/btree/node.rs and the line and column pairs
(367,9), (1538,13), (698,9) and (240,77).

The normalized CIE, CFA program and 49 LSDA bytes agree. The same
shift, length and per-byte controls apply to bulk_push. The cleanup
has 145/157 raw, equal frames and no differences outside its own
relocation fields. Its existing placement and the other four
previously registered collector helpers get no new credit. Only
bulk.py --register adds a placement, at 0x1d1e010 in rust-alloc.
Run make catalogue afterwards. The two tree bodies together span 3,504
target bytes include 3,350 raw matches and 3,348/3,348 outside
39 fields. No allocation implementation or panic path closure is
claimed. Run the following additional check after the two builds.

```sh
python3 -B "$d/bulk.py" work/tw-tree-{a,b} | diff -u "$d/bulk.log" -
```

## Registration on main (2026-12-23)

Main already held 0x1d1e010 from other packets when this one landed, so no window is registered from here; the packet is kept because later packets compile its source. The comparison above is unchanged.
