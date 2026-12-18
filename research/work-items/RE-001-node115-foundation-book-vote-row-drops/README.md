# RE-001 #3906 · Book and pending vote row cleanup

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference fe2c24cc17. Do the row cleanups reached by five L1Map
visitors agree with their caller-side strides and nested drop order?
Static only. All addresses below are ELF VAs.

## Observations

| FDE, exclusive end | Direct calls (caller start → site) | Raw | Outside fields |
| --- | --- | --- | --- |
| 0x36ce420..0x36ce4f1 | 0x3734590 → 0x3734abd, 0x3763f50 → 0x376420b | 170/209 | 165/165 |
| 0x36ce500..0x36ce5d1 | 0x3743370 → 0x374362b | 170/209 | 165/165 |
| 0x36d6fd0..0x36d709f | 0x372eed0 → 0x372f250, 0x3768480 → 0x3768710 | 189/207 | 187/187 |

The first three callers multiply by 112 at 0x37345c5, 0x3763fb5
and 0x37433d5. Both drops start with the set at +88, call
0x392f8e0, test capacity at +24, and release eight-byte elements.
The tag at +56 selects 0x39337c0 for the tree or 0x458bc60
for the ring. The latter path frees capacity times 224. On unwind
the calls at body offset +0xbe differ. The first targets 0x36d1c00
and the second 0x36d1c70. Those registered 108-byte drops have the
same five destinations, including 0x39337c0 and 0x458bc60.

The last two callers load 136 into edx at 0x372ef40 and 0x37684f0.
The pending drop tests the map at +104 and materializes a consuming
tree iterator for 0x393a200 or calls the ring drop 0x458c6e0.
A shift by five and multiplication by three give a 96-byte stride.
Four calls in the ring drop reach 0x452fc60, where the two inner
maps start at +32 and +64 and free elements of widths 32 and 20.

## Inference and implementation

The book interpretation follows the first caller in
[book user rows](../RE-001-node115-foundation-book-user-rows).
The other two visitors in RE-001-node115-p06-l1map-readers support
the same layout. The vote interpretation follows the EthEventId and
UniqueKeyState model at 0x372eed0 in
[the serde visitors](../RE-001-node115-foundation-l1-map-serde-visitors).
The Rust probe retains the drops of both single rows and vectors,
the book trees, a vote pair and the consuming iterator. Its key types,
opaque 104-byte prefix, order payload and inner maps are layout models.
In particular the two strings approximate fields that need cleanup.
The conditional element drops inside 0x458bc60 remain unresolved.

Two clean post-ThinLTO builds reproduce the same two distinct bodies
(416 bytes) across three FDEs (625 bytes, 529 raw equal, 517/517
outside 27 four-byte PLT32 or GOTPCREL fields with addend -4).
No fully raw match. The two book copies share a compiled hash.
The comparison checks their individual bindings, including the distinct
cleanup field at +0xbf. It gives no additional credit for callees.
CGU 2 contains both matches. With the default LLVM threshold that
unit produced 204 and 115 bytes instead of 209 and 207. Threshold
350 is an experimental probe setting.

[The replay](compare.py) checks full function boundaries, relocation
roles and targets, allocator and panic slots, the unwind import and
the 40/40/16-byte exception tables. It compares CIE and FDE data
outside personality, CIE distance, PC and LSDA references. A one-byte
shift and opcode flip fail byte qualification. Flipping each operand
and exchanging the two valid cleanup destinations pass the mask alone
and fail binding checks. See [raw output](offline.log) and
[operand records](census.json). Exact type names, recursive code and
data identity, vtables and linked placement remain open. No gate change.
Next compare the conditional order payload against the ring destructor.

## Reproduction

From repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12 with assertions, Capstone 5, pyelftools and GNU c++filt.
Use fresh directories. No captured or probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-book-vote-row-drops
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 2 3; do bash "$p/build.sh" "work/book29-$i"; done
python3 -B "$p/compare.py" work/book29-{2,3} >work/rep29.log
cmp "$p/offline.log" work/rep29.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
bash "$p/build.sh" work/book29-ctrl default
nm -S work/book29-ctrl/x86_64-unknown-linux-gnu/release/deps/row_cleanup-*.row_cleanup.*-cgu.2.rcgu.o | c++filt | grep -E 'drop_in_place.*(Book|Pending)'
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Registration uses census.py
--register and make catalogue.
