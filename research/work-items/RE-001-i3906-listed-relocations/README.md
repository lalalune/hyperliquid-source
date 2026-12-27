# RE-001 #3906 · Foundation relocation placements

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. The question is whether relocation placement accounts for
every remaining difference in the four first-party and 17 dependency-tagged functions in
the [Foundation issue](https://github.com/lalalune/hyperliquid-source/issues/3906).

| Comparison | Bytes equal | Bytes compared |
| --- | ---: | ---: |
| Filed input bodies | 22,336 | 24,861 |
| Placed | 24,861 | 24,861 |

The [records](records.json) retain the prior registry row, original
source slice and hash, relocation pointer, decoded operand kind and
destination for each window.
The first-party entries at `0x2327610`, `0x23fdb60`, `0x3fc1c70` and
`0x4fc1660` account for 7,498 bytes. The other 17 cover 17,363 bytes.
Six entries are tagged rust-std, two rust-core and nine vendored-crates. Attribution stays as filed. Each
interval must agree with a decoded .eh_frame FDE. The prior builds
and their source licenses remain in their respective packets.

The inputs are those on main at `c4e9c7e449a87913170a727108e731ad559d3f90`.
Five dependency rows already contain a prior candidate. The earlier
`e992f99cc2e` snapshot needed 526 fields in the 17 dependency rows.
These inputs need 484 fields there and 166 in the four first-party
rows. The promotion preserves both levels of evidence. The two groups
had 15,484 and 6,852 equal bytes respectively before this placement.

[Replay](replay.py) uses the [existing placement checks](../RE-001-node115-agy-foundation-relocation-fields/verify.py)
for operand forms, FDE starts, PLT slots, sections, GOT relocations
and TLS bounds. It then re-encodes displacements from the observed
destinations into a copy of each compiled body. All original four-byte
fields must be zero, in range and disjoint. No other bytes are masked.

* 207 PC32, 160 PLT32 and 263 GOTPCREL fields use destination plus
  the -4 addend minus the field address.
* Two PC32 references at offsets 657 and 1,256 of `0x4fc1660` use a
  +20 addend. The symbol base is `0x64f01c0` in .data. Both RIP-relative
  instructions read `0x64f01d8`, the REPORT member at +24.
* 12 TPOFF32 fields also require the recorded TLS offset plus the
  source addend to agree with the displacement.
* Six initial-exec GOTTPOFF references use the local-exec relaxation.
  The source instruction determines the three prefix, opcode and ModRM
  bytes of each replacement. The displacement must lie in PT_TLS.

The [placed output](placed.bin) concatenates the bodies by increasing
start. The [offline log](offline.log) gives per-body counts and hashes.
Controls include shifting a call target, overlapping two operands,
flipping a source field, changing a TLS addend and rejecting unsupported
TLS addressing modes and opcodes.

```sh
p=research/work-items/RE-001-i3906-listed-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B tools/run_tests.py --only tests/test_foundation_listed_relocations_115.py
```

The destination observations depend on #115. Equality after placement
does not predict a link map, verify callee semantics, equate referenced
data or settle ownership. The unwind check here establishes extents
only. Identity and all full-scope gates remain unchanged.
