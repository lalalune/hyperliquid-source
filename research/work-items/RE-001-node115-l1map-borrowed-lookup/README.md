# RE-001 #3906 · Borrowed map lookups and two deque searches

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis with reference 02b1cabfda. Three first-party lookups and
two rust-alloc specializations. No gate, caller or twin credit.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33 run

```sh
p=research/work-items/RE-001-node115-l1map-borrowed-lookup
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Capture used `python3 -Bu "$p/census.py" --write >"$p/offline.log" 2>&1`
followed by `python3 -B "$p/register.py" --write` and `make catalogue`.
The log lists arguments, source hashes, compared calls and controls.
The independent MIT probe compiles the existing vendored bytes 1.11.1
with its std feature and original license, using rustc directly.
No Cargo resolution, network access or captured execution. Only Rust
model tests execute.

## Observations

All bounds are linked ELF virtual addresses with exclusive ends.
Subtract 0x1000 in these text ranges for file offsets.

| FDE | Range | Call site | Raw equal | Equal outside fields |
| --- | --- | --- | --- | --- |
| 0xe554a8 | 0x3cc6240..0x3cc62e9 | 0x38b9c9a | 162/169 | 161/161 |
| 0xe55658 | 0x3cc68e0..0x3cc698c | 0x38b9808, 0x38babfb | 165/172 | 164/164 |
| 0xe55534 | 0x3cc63e0..0x3cc653e | 0x44915f2 | 343/350 | 342/342 |
| 0xed0538 | 0x4556060..0x45562d3 | 0x3cc64e0 | 607/627 | 607/607 |
| 0xed10e4 | 0x455c7d0..0x455cb20 | 0x3cda6e3 | 828/848 | 828/828 |

The first two lookups both split on the signed minimum niche at +0x13,
call a tree search at +0x2a or a deque search at +0x46 and reject
out-of-range deque indices at +0x55. Both skip 16 bytes in the row
to return a value address. The 72-byte row gives a tree value stride
of 56 at +0x92. The 56-byte row gives a tree value stride of 40
at +0x96. Both use tree value base +0xb8. The second lookup also
has a caller at 0x38babfb in the FDE starting at 0x38ba5d0.

At 0x44915f2 the caller in 0x4491460 passes the map, a pointer and
a length. It tests RAX for zero and reads +8 and +16 on a hit.
0x3cc63e0 tests the signed minimum niche at +0x1d. Its tree path
reads a word count at node+0x21a, walks 24-byte keys and descends
through node+0x220. The hit arithmetic at +0x139 returns the address
of a 24-byte value. For the ring, +0x100 calls 0x4556060 and +0x107
rejects a miss. A checked logical index wraps once and returns
row+24 in a 48-byte record. The body has no write to the map.

0x4556060 compares stored pointer/length at +8/+16 to the borrowed
key. When the second physical slice exists it compares its first
key before searching either slice. Equality at that pivot returns
the first slice length. Each comparison uses the shorter length,
then the difference in lengths when the prefix matches.

The call at 0x3cda6e3 comes from a different insertion FDE, 0x3cda570.
Its deque search scales by 88 at +0xad and +0x12a. It compares the
same pointer/length fields on both keys and breaks ties using unsigned
words at +32, visible at +0x16c and +0x1d5. The caller's tree path
advances by 40 at +0x44a and compares the same suffix at +0x43d.
Its key release at +0x302 calls through [RAX+32] with the address
of key+24, the pointer and the length.

## Inferences and comparison

The tagged model uses the MIT key from RE-007-risk-oracle-tree-search
with opaque arrays for the two values. In this build all four helper
bodies match raw, including the tree searches at 0x35bf030 and 0x35bde50
and deque searches at 0x4558710 and 0x455bfa0. Their comparison records
are nested under the two lookup records. These dependencies already
have registered windows, so none is added here. The evidence supports
a common tag, byte and unsigned index ordering. Semantic names for the
40-byte value and its keys remain tentative.

The string lookup layout is consistent with L1Map<String, String> and a
borrowed str. The small search is compiled in the same build and its
symbol is checked against the lookup relocation. The second search
uses a Bytes and u64 key, with a 48-byte opaque value. Its caller's
release pattern supports the Bytes interpretation. Exact source
names, UTF-8 invariants and the original bytes crate revision remain
unresolved. The value is never read by the search.

Two clean builds with ThinLTO, 16 codegen units, inline threshold 275
and import limit 100 agree on unmodified text and records. bodies.bin
concatenates the five object sections in table order. census.json
retains hashes, field offsets, symbols, destinations and unwind bytes.
The replay compares 2,102/2,102 non-field bytes and resolves five
four-byte PLT32 calls and eleven four-byte GOTPCREL references. Slot
0x64dfb50 has a GLOB_DAT relocation for memcmp. CFI agrees allowing
pointer relocation and trailing alignment nops. No LSDA or vtable
call occurs in these five windows.

Tests exercise both tagged widths, empty, wrapped and multilevel maps, pointer identity,
prefixes, non-ASCII bytes, unsigned suffix ties and insertion indices.
Every window rejects shifted, short, extended and wrong-destination controls
and a low-bit flip at every byte. Raw agreement totals 2,105/2,166.
The imported memcmp implementation, other caller paths, full link and
whole-node identity remain open. Next test the full 0x3cda570 insertion
with a four-way tagged value and verify its drop dispatch separately.
