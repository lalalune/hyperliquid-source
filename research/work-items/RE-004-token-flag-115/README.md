# RE-004 #3908 · When does the spot token flag lookup return true?

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 77930118e6. The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
listed 0x3c4a8c0 as a bracketed residual. This comparison covers its entire
238-byte FDE. One relocation-qualified match, zero raw matches, zero unmatched
over this one root. No gate change.

## Evidence

All addresses are linked ELF VAs. The [record](census.json) includes the
raw target, the two sets of frames, and the compiler's relocation. The
[object body](bodies.bin) is unplaced. The target .text file offset is
0x3c498c0. The FDE ends at 0x3c4a9ae followed by two INT3 bytes.

* The [spot preprocessing caller](../RE-010-node115-exchange-spot-preprocess/README.md)
  prepares R15 from RCX+0x90 at 0x2bb3413. At 0x2bb34be it passes R15
  and R12 to the lookup through 0x64e7818. R_X86_64_RELATIVE resolves
  that slot to this root. A zero AL at 0x2bb34ca skips to 0x2bb3511.
  This is one selected caller.
* At 0x3c4a8cb, negating the word at +0x2e8 overflows only for the top
  bit alone. That path uses the root at +0x2f0 and height at +0x2f8.
  It compares unsigned keys from node+8 with a 16-bit count at +98
  decimal, descends via node+112+8i and reads the hit byte at +100+i.
  An empty root or a leaf miss returns zero.
* Otherwise the E8 at 0x3c4a95a calls 0x4556d70 with the deque and
  address of the saved key. The caller rejects an odd tag and any
  index at or above +0x300. It adds the head, subtracts capacity once
  if necessary and reads offset 8 in the resulting 16-byte row.
  Both successful paths join at 0x3c4a997 and XOR the byte with one.

## Inference and comparison

For valid Rust metadata the result is true exactly for a present, clear
Boolean. Missing and set both yield false. The inferred map offset is
0x378 relative to the caller's RCX. The Rust projection uses this tree's
MIT L1Map storage and spells out both lookup branches. A direct get with
is_some_and emitted 239 bytes with a different pointer register and LEA.
The explicit match with map_or emits 238 bytes. It agrees on 235 raw bytes
and all 234 outside one R_X86_64_PLT32 field at +155, addend -4. Placing
that single field at 0x3c4a95b for the verified helper reproduces every
byte. No other same-length .text FDE matches under that mask.

The actual relocation's symbol names a second codegen unit's 289-byte
VecDeque::binary_search_by. Its complete body matches 0x4556d70..0x4556e91
raw with no relocations. It already has [foundation evidence](../RE-001-node115-foundation-map-search/README.md)
and earns no new credit. Neither function uses a vtable or static data
reference. The CIEs agree. After length, CIE pointer and initial PC, the FDEs
agree through the target end with four extra zero padding bytes in each
object. Neither target has an LSDA.

## Reproduce

Run from the repository root. The [offline log](offline.log) gives compiler
and input identities. The script uses rustc 1.95.0, edition 2024, optimization
3, overflow checks and 16 codegen units, with the repository module and
the standard library only. Each build is compared independently. Only the
new Rust tests run. The captured ELF is read statically.

```sh
p=research/work-items/RE-004-token-flag-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c4a8c0 --stop-address=0x3c4a9b0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2bb33a0 --stop-address=0x2bb3511 artifacts/node/115/hl-node
make verify catalogue-check
```

Controls mutate the map displacement, XOR, object field, linked destination
and helper tail. Three projection tests cover 64 deque heads, lengths
0/1/2/31/63/64, tree sizes through 256, gaps, both flag states and the
maximum key. Two existing map tests also run. This leaves the flag's nominal
business name, writes and transitions, invalid Boolean bytes, complete caller
coverage, final unwind placement and whole-component identity open.
Next trace how the token flags get populated in spot metadata.
