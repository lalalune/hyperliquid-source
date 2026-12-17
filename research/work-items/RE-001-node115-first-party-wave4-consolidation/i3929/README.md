# RE-002 #3929 · Wave 4 constants ownership

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8d19506b000f3126c0b8c71648832df8c2dd5996`, Python 3.12.3.

The sharded loader from `f763795c36cc07475618fcb007f9a50866a0c62e`
finds all 511 windows (116,064 B). Comparing Wave 4 rows in
`research/byte-windows/fp-constants.json` across
`d0bfb5bc00998dcdaa1bbfe2a23433070e25b971^..d0bfb5bc00998dcdaa1bbfe2a23433070e25b971`
shows nine added dependency tags and no other Wave 4 change. The tenth
tag at 0x17785d0 belongs to Wave 3. No withdrawal occurred.

[CGU symbols](../../RE-015-node115-constants-cgu-order/records.json)
support the owner mapping. The [linked bodies](../../RE-015-i3909-cgu-reloc-placements/linked-comparison.json)
match all 1,001 target bytes without masks. The test checks the nine
original census hashes through prior_candidate and retains the separate
18-window (9,332 B) checks. Total dependencies are 27 windows (10,333 B).
The owner is inferred from rebuilt counterparts. Identical thunks alone
cannot identify an original symbol in the stripped node.

## Offline replay from the repository root

```sh
sha256sum artifacts/node/115/hl-node
t=tests/test_first_party_wave4_consolidation_115.py
git show 8d19506b000f3126c0b8c71648832df8c2dd5996:"$t" > work/i3929-wave4-base.py
python3 work/i3929-wave4-base.py -v
python3 "$t" -v
python3 -m unittest -v tests.test_constants_cgu_attribution_115 tests.test_constants_i3909_cgu_reloc_placements_115
```

[Before](before.log) has one failure (checkout prefix removed).
[After](after.log) has 13 passes including wrong-owner, missing-tag,
byte mutation and placement controls. Static checks used committed
compiler evidence. Cargo 1.97.1 and rustc 1.97.1 were installed.
Only Cargo metadata was checked with `cargo +stable metadata --locked --offline --no-deps --format-version 1 --manifest-path research/work-items/RE-015-node115-constants-cgu-order/harness/Cargo.toml`.
Pinned 1.95.0 rebuild remains for integration. No gate change.

## Direct .text comparison

Each ID ends in its start VA. Columns give exclusive end VA, owner,
equal byte count and first eight bytes in hex. The comparison used
the ELF .text file offset plus the start VA minus the section VA.

```text
node115-fp-w4-1772f80 0x1772f94 rust-alloc 20 4889f0488b770848
node115-fp-w4-1774bf0 0x1774c56 rust-std 102 534883ec50488b07
node115-fp-w4-1774c60 0x1774c79 vendored-crates 25 488b3e488b460848
node115-fp-w4-1774c80 0x1774ce6 rust-std 102 534883ec50488b07
node115-fp-w4-1774e40 0x1774e59 vendored-crates 25 488b3e488b460848
node115-fp-w4-1777fb0 0x1777fc4 rust-alloc 20 4889f0488b770848
node115-fp-w4-1778590 0x17785a3 rust-core 19 4889f0488b37488b
node115-fp-w4-17785b0 0x17785c9 vendored-crates 25 488b3e488b460848
node115-fp-w4-1778840 0x1778ad7 rust-core 663 55534889f84801f7
dependency-only changes / raw-equal bytes 9 1001
```
