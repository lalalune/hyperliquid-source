# Foundation L1Map ring searches on node #115

Issue #3906, RE-001 / RE-002. Five reconstructed insert paths call entry functions
that search a compact ring before deciding whether a missing key requires promotion.
All addresses below are Linux x86-64 ELF virtual addresses for node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Insert | Entry | Search | Search key and row stride | Raw bytes equal |
| --- | --- | --- | --- | ---: |
| 0x2dafc10 and 0x2daed00 | 0x2db67b0 and 0x2dbaf90 respectively | 0x24c5280 | unsigned u64, 16 bytes | 289/289 |
| 0x4dd9ad0 | 0x4dc14b0 | 0x57f47c0 | unsigned u64, 16 bytes | 289/289 |
| 0x4dd3180 | 0x4dc6910 | 0x57f5db0 | unsigned u64, 32 bytes | 289/289 |
| 0x4dd0520 | 0x4dc2d80 | 0x57f3e50 | first 20 bytes in lexicographic order, 32 bytes | 444/459 |

The checker decodes both direct call displacements for each path and confirms the
following branch operands. A found key and a miss in a ring of length at most
63 take the same compact-entry branch. The table counts each destination once.
[Raw call edges and comparisons](comparisons.json) · [Previously measured insert operands](../RE-001-node115-l1map-linked-operands/operands.tsv)

## Source and comparison

The independent Rust harness takes the address of the standard library's
`VecDeque::binary_search_by` method to obtain its function section. The wrapper's
object relocation identifies the emitted Rust alloc method for each key and row
shape. rustc 1.95.0 (59807616e) builds three distinct methods totaling 1,037
bytes. The two ordinary inlined scalar wrappers instead produce 291-byte
functions. Their full-section hashes are retained as failed comparison candidates.
[Harness](search.rs) · [Compiled method sections](bodies.bin)

The four caller-linked destinations cover 1,326 bytes. Of these, 1,311 agree raw,
and all 1,306 bytes outside the source object's relocation fields agree. The
five four-byte GOTPCREL fields in the byte-key method bind to the same native
GLOB_DAT slot at 0x64dfb50 for memcmp. The earlier three scalar functions have
no text relocations. All four CIEs agree exactly. The scalar FDEs agree outside
the CIE pointer and initial PC. The byte-key source FDE also carries four extra
trailing DW_CFA_nop bytes and a different record length. Raw source and target
records, masks and displacement differences are retained.

Scanning .text FDEs for the three exact method lengths produced 38 matching
bodies, including the four called here. They total 13,022 bytes, 12,808 raw
equal. Every masked field was linked back to the memcmp import. The other
34 bodies have no caller ownership assignment in this packet. Only the four
linked bodies enter the dependency registry. The 276 first-party Foundation
windows and their 59,414 bytes retain their existing scope. The five entry
parents, concrete original generic types, libc implementation selected at
runtime and the full component denominator remain open.

## Offline replay

Use a Linux x86-64 host with Python 3, LLVM readobj 23.1.3 and Rust 1.95.0
with LLVM 22.1.2. From the repository root run the commands below. The captured
node is read as data. The behavioral fixture executes the independent Rust
harness. Its 997,696 comparisons exercise misses, every byte of the 20-byte
key, unsigned extrema, split storage and duplicate keys across the seam. The
binary comparison separately rejects changed source opcodes, shifted target
starts and a changed memcmp displacement that passes the masked comparison.

```sh
p=research/work-items/RE-002-node115-l1map-ring-search
out=work/l1map-ring-search
python3 "$p/compare.py" "$out"
cmp "$p/bodies.bin" "$out/bodies.bin"
cmp "$p/comparisons.json" "$out/comparisons.json"
rustc +1.95.0 --edition=2024 -C opt-level=3 -C overflow-checks=on "$p/cases.rs" -o "$out/cases"
"$out/cases"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Behavioral cases](cases.rs) · [Offline output](replay.txt)
