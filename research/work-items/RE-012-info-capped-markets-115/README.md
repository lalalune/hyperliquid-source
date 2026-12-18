# RE-012 #3921 · Which market names enter the at-cap set?

Info API on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 7952b429b5. Addresses are linked ELF VAs, ends
exclusive. Static only. No captured or rebuilt program ran.

## Evidence

Both sites were bracketed residuals in the [Info API inventory](../RE-015-node115-info-api-mapped-inventory/).
The [query map](../RE-015-node115-info-api-query-map/query-map.json)
has an empty wrapper list for perpsAtOpenInterestCap. From its outer
poll 0x2968e70 the load at 0x2968f76 picks table 0x6443450. The call
at 0x2968f89 uses +24, whose RELATIVE addend is 0x29820d0. That poll
loads a second table at 0x2982153 and calls its +24 at 0x2982175.
Table 0x6442dc0 selects 0x2979f50. Both table headers and their drop
and poll slots are checked. At 0x2979fc0 the latter poll directly
calls 0x29d5120. Both 0x29d51ab and 0x29d594c call 0x2a4ea20.
This establishes a static path through the second boxed future.

The full FDEs, reconstructed symbols, immediate operands and edges are in
[census.json](census.json). The three observed calls to 0x2eed380 are
at 0x2a4ebe2 and 0x2a4ed6f inside 0x2a4ea20 and at 0x2b81488 inside
0x2b80e80. Each builds five words from one row pointer, zero, the
length at row +16 and two copies of that pointer. They pass a result
buffer and this iterator state. No ownership claim on either caller.

At 0x2eed3b0 the set builder calls 0x2eec960. Both loops there check
the range before forming an asset ID from the word at row +80 times
10,000 plus the index. At 0x2eec9b8 and 0x2eecb0d multiplication
overflow branches to panic. At 0x2eec9c4 and 0x2eecb19 addition carry
does likewise. Calls at 0x2eec9da and 0x2eecb2f go through slot
0x64e5a78 to 0x44883f0. Both false paths skip the name lookup.
The cap interpretation follows the [predicate analysis](../RE-006-oi-cap-at-cap-test-115/README.md).
[rows.rs](rows.rs) leaves that function external. Row models its
prefix only and cannot replace the complete input to the predicate.

The accepted path compares the quotient against the row ID at
0x2eeca1d and 0x2eecb74. It checks the remainder against the market
count at 0x2eeca3c and 0x2eecb92. Mismatch, out of range and zero
name length yield an empty string. No filtering step removes it.
For example, in a hypothetical row with more than 10,000 markets
the first crossing at index 10,000 would give an empty string if
the predicate accepted it. Whether such a row is possible is unknown.
The copies use a 32-byte market stride, string pointer at +8 and
length at +16. The first accepted name allocates 96 bytes for four
strings. Exhausting the range before that returns a zero-length vector.

At 0x2eed3ba zero names bypass tree construction. One skips sorting.
For two through twenty names the call at 0x2eed44b goes to insertion
sort. The comparison at 0x2eed435 sends 21 and above through slot
0x64e8b58 to 0x2eee500. The sorted iterator goes to 0x2f08dc0 and
0x2ecee00 for bulk construction. This supports a BTreeSet of owned
strings with duplicates collapsed. No response encoding is asserted.

## Implementation and comparison

| FDE | Raw equal | RELA fields | Placed | Unique in same-size single-start FDEs |
|---|---|---|---|---|
| 0x2eec960..0x2eecd3b | 893/987 | 24 | 987/987 | 1/24 |
| 0x2eed380..0x2eed480 | 231/256 | 7 | 256/256 | 1/141 |

The vector contains the inlined domain filter and projection. The set
is a rust-alloc dependency. Zero raw-equal bodies. [bodies.bin](bodies.bin)
holds unplaced compiler bytes in census order. Only the uniqueness
scan skips the four-byte relocation fields. Placement uses destination
plus RELA addend minus field VA with target-informed GOT slots for
GOTPCREL, data addresses for PC32 and functions for PLT32. Every
field starts at zero. Moving any one destination by one or flipping
the first opcode fails. Changing the asset radix to 10,001 changes
20 vector bytes outside the relocation fields and leaves the generic
set code identical. The checker retains both outcomes.

Nine additional comparisons come from the same objects, without
registration. Both vector drops (0x2eee420 and 0x2ee8bd0) have equal
code and separate caller edges. Insertion sort, drift entry, bulk
builder, bulk push, consuming iterator drop, reserve and grow all
match after placement. The two selected FDEs, drift entry and bulk
builder have four extra trailing zero CFI bytes in the objects.
The other CFI bytes and decoded LSDA call-site tables agree. The bulk
push assertion data and four source locations match. The four asset
overflow references select 0x6461258, a location in l1/src/asset/pdi.rs.
The source points into rows.rs and this location remains different.
The checker binds runtime slots and imports. No vtable fields appear
in the selected pair. Predicate implementation, deeper sort at
0x2ed2080, unwind helper 0x2ecb1f0, whole exception metadata, allocator
internals, full caller semantics and linked identity remain open.

## Reproduce

Run at repository root with the locked dependencies cached offline.
[build.sh](build.sh) uses rustc 1.95.0 with checked overflow, optimization
level 3, 16 CGUs for the rlib, five CGUs and ThinLTO for the static library.
The existing locked harness supplies jemallocator. [offline.log](offline.log)
records tool versions and matching hashes of all 32 extracted objects
per build, including the negative control.

```sh
set -eu
p=research/work-items/RE-012-info-capped-markets-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i24C work/i24D; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c cap.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i24C/cap.sha256 work/i24D/cap.sha256
```

No gate requested. Next trace the two result paths in 0x2a4ea20 to
determine how the caller selects the DEX and propagates lookup errors.
