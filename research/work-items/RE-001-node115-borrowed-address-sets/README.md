# RE-001 #3929 · Borrowed address sets at 0x22bb880, 0x22bdb00 and 0x22bdfa0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 01977902f9. Foundation allocation, rust-alloc dependency.
Can a borrowed key projection explain three empty S3 ledger rows with
the same length but different input strides and calls?

## Observations

All intervals are half-open ELF VAs. The checker decodes from each
caller FDE start to its end. The sites below are direct calls.

| FDE | Caller sites | Ring stride | Tree next | Bulk push | Large sort slot → code |
| --- | --- | ---: | --- | --- | --- |
| 0x22bb880..0x22bbd19 | 0x28a9f8b, 0x28aa8e1, 0x28ab611, 0x28aca53, 0x28ad493 | 96 | 0x238a120 | 0x1cf4750 | 0x64e4e08 → 0x36e2eb0 |
| 0x22bdb00..0x22bdf99 | 0x2699736, 0x2922ee8, 0x2923128 | 20 | 0x2387b20 | 0x1cf4750 | 0x64e4e08 → 0x36e2eb0 |
| 0x22bdfa0..0x22be439 | 0x28aa136, 0x28aa2a3, 0x28addfe | 96 | 0x238a120 | 0x1cdcdb0 | 0x64e4df8 → 0x4f3cef0 |

Each function copies 72 bytes of iterator state. Tag 2 selects two ring
spans. The first increment uses the stride above, and the size hint
divides by the same stride via shifts and reciprocal multiplication.
The tree calls have displacement fields at +0xae and +0x2a4. Both paths
copy 16+4 bytes per key. Empty input clears the root and length. A
singleton skips sorting. Lengths 2 through 20 go to 0x26c8910, with
the larger case using the slot at +0x457. The final builder call has
its operand at +0x3ca. The existing [vote collector](../RE-001-round-22bc500/)
shares the narrow shape but differs in both of those destinations.
Its extent is excluded.

## Interpretation and comparison

The compiler symbol identifies alloc's BTreeSet::from_iter. The
[stake count](../RE-008-node115-stake-count-gate/),
[digest selection](../RE-017-node115-digest-selection-transition/) and
[response projection](../RE-012-i3921-info-api-ownership-key-collector/)
observations support address keys. The Rust probe reuses the round
packet's L1Map iterator, cloning keys from rows with unit values or
nine u64 words. Those are layout representatives. The ballot caller
provides compilation context. Neither a common application owner nor
the value types are inferred from this comparison.

Each of the three complete 1,177-byte FDEs has 1,130 raw-equal bytes
and all 1,125 bytes equal outside 13 four-byte operands. The linked
.rela.text entries are PLT32 and GOTPCREL. census.json records both
destinations, symbols, addends, GOT resolutions, CIE/FDE bytes and
LSDA tables. CFI agrees after excluding address fields and trailing
DW_CFA_nop padding. Each LSDA header and 35-byte call-site table
agrees. The personality slots are resolved on each side. There are
no vtable or literal references in these roots. bodies.bin holds
two compiled bodies, narrow then wide. The wide pair shares one
source offset. Only the three disjoint target extents are registered.

Helper placements are checked separately against existing evidence.
0x238a120 and 0x1cdcdb0 retain two and six PC32 fields respectively.
The six other referenced placements checked in placed() are raw equal.
The probe's iterator trampoline reaches 502 or 506 bytes against
534 or 538 in the node. Reserve is 117 versus 142. Bulk push is
2,121 versus 1,713 for two roots. Equal-size local helpers have
no recursive identity claim. Allocator, error and unwind bindings
are checked by role. Indirect callers, full exception linkage, other
helpers, whole-ELF identity and the component gate remain open.
Next compare the consuming iterators at 0x22b9bf0 and 0x22bd170.

## Reproduce

From the root with rustc 1.95.0 (59807616e), cached locked crates,
GNU binutils, Python 3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-001-node115-borrowed-address-sets
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" >work/borrowed-address-sets.log
diff -u "$p/offline.log" work/borrowed-address-sets.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Static only. build.sh delegates to the locked allocator build and round
probe with opt-level 3, checked overflow, five codegen units, ThinLTO
and --emit-relocs. Both links per width reproduce the same .text hash
and records. Removing the second sort yields 1,171 bytes for each
width. Swapping input widths retains length and field positions but
only 1,103 of 1,125 unmasked bytes agree. The verifier rejects 1,194
mutations per extent including truncation, extension, source flips
and target redirects. It also rejects omitting any one field.
Regenerate with the census command plus --write, then --register
and make catalogue. No gate change requested.
