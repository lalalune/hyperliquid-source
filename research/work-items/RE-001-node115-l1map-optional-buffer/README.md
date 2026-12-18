# RE-001 #3906 · What does 0x4db2f80 sort and discard?

Foundation, Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 7c4ad126a6. One L1Map constructor. No gate change.

## Observations

The mapped inventory bracketed this function. The replay locates its
.text FDE at [0x4db2f80,0x4db3158), file [0x4db1f80,0x4db2158).
Starting from the corresponding FDE boundaries, it verifies calls at
0x5986057, 0x59bc327 and 0x59c012a. Caller coverage is partial.

At 0x4db2fc9..0x4db2fd4 the equality loop compares qwords 40 bytes
apart. On a duplicate the code writes 0x8000000000000001. The cleanup
loop sets RBP to row+16. At 0x4db3009 it loads row+8 and skips either
0x8000000000000000 or zero. At 0x4db3017..0x4db3025 it loads the
pointer at +16 and uses SHL by 3 followed by LEA with scale 2 to free
24 times the capacity through the slot loaded at 0x4db2ff5.
Above 64 rows the distinct path calls 0x5158d40 at 0x4db3058.

The 191-byte insertion sort at 0x53edaf0 agrees raw, including unsigned
JAE at 0x53edb4e and JB at 0x53edba3. The two stable sort paths lead
through 0x36e7630 and 0x36ed410 to distinct drift and quicksort bodies.
The replay follows their mutually recursive edges, including slots
0x64ea5e8 and 0x64ea118. Both use 0x7c95f1 for `mid > len`. The
two Location records at 0x64840d0 and 0x64840e8 point to 0x440d59.
Their 95-byte path, line and column agree with the compiled Rust core
quicksort.rs at 77:31 and 71:23. See [offline.log](offline.log).

## Implementation and comparison

[rows.rs](rows.rs) reuses the independent alt-l1map-bulk constructor
and the alt-l1map-insert map. Inference from the comparison, niche and
free size gives a u64 key and optional vector of 24-byte items.
The p06-l1map-readers registry entry for 0x4cc1600 independently uses
the same buffer shape. The final u64 is a size witness. Domain names,
element fields and actual value type remain unknown.

Two clean ThinLTO builds agree. The root matches 433/472 bytes raw
and 428/428 outside 11 PLT32 and GOTPCREL fields. All fields must be
four bytes with -4 addends, zero object contents and the recorded linked
destinations. The replay checks direct and indirect operands, helper
PC32 data references, slot relocations, imported symbols, resume stub,
CIE and FDE instructions allowing trailing zero padding, and the 44
root LSDA bytes. Truncation, extension and one bit flip at each byte
position are rejected. Changing the element stride to 16 produces a
468-byte constructor.

[census.json](census.json) retains each comparison and body hash.
Twenty helper extents qualify. Collapsing identical compiled bytes
leaves fourteen distinct bodies, including the raw-equal sort.
The four vector drops and the pairs of driftsort, drift and quicksort
instances are each counted once in that number. Their linked destinations
are checked individually.

## Comparison with the registered copy

At c6f0aa41fc the #11355 entry for 0x4db2f80 reuses 0x3cb67f0.
The independent build gives the same constructor body hash and field
positions. This packet checks the calls that the copy analysis marked
as different. The table lists operand offsets from the constructor
start and the raw comparison for each destination in this build.

| Offset | Earlier callee | Callee at 0x4db2f80 | Raw bytes |
| --- | --- | --- | --- |
| +0xd9 | 0x3893270 | 0x5158d40 | 343/376 |

The [cross-check](../RE-001-node115-l1map-address-nonce/differing.py)
decodes these direct calls in both bodies and requires the local
relocation symbol to name the compared helper. It uses the offsets
from `differing_fields` in
[the copy evidence](../RE-001-node115-exact-copy-registration/differing.json).
Other pairs with different addresses can have equivalent referents.
No new coverage is claimed.

## Reproduce

From the repository root on x86-64 Linux with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. The log includes the exact
rustc commands with 16 codegen units, overflow checks, opt-level 3
and the composite-rows allocator driver. No Cargo graph. Only the
independent Rust tests execute. They cover unsigned extrema, offsets,
absent, empty and populated buffers, duplicate keys with differing
values and lengths 0, 1, 2, 20, 21, 64 and 65.

```sh
p=research/work-items/RE-001-node115-l1map-optional-buffer
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B research/work-items/RE-001-node115-l1map-address-nonce/differing.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate the comparison with census.py --write.

## Limits

Source and target extents differ for 0x5963650 (252/233), 0x59d5610
(156/151) and 0x4cc1600 (2437/2432). Next compare the iterator cleanup
in the p06 compilation context with the five extra bytes here. External
allocator and panic implementations, other data and vtables, final link
layout and whole-ELF identity remain open.
