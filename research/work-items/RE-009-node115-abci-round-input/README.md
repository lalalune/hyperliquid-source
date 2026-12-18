# RE-009 #3923 · Owning iterator inside the ABCI round producer

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5efde8b618558fc1aaa03dd695c173b6735c2617. Component abci.
Which collection is dropped at 0x2c749fb before the second cleanup at 0x2c74a08?

## Evidence

All coordinates are ELF VAs. The [return packet](../RE-009-node115-abci-round-return/README.md)
binds the call at 0x22ede0b to [0x2c71eb0,0x2c74a69). In this producer:

- 0x2c729fd..0x2c72a2e writes nine words starting at rsp+0x30.
  At 0x2c72a44 tag 2 branches to the ring. At 0x2c72ac0 the zero count
  skips extraction. Otherwise the head wraps conditionally, the count
  decreases and three 16-byte reads transfer one row at head times 48.
- The other arm passes rsp+0x30 to 0x24432e0. With a nonnull result
  it copies 20 bytes at node+0x110+index*20, then 24 bytes at
  node+8+index*24. The inner step at 0x2c72c06 uses 0x2444c50 and
  loads an eight-byte key at node+8+index*8.
- During unwind, 0x2c749e6 runs the inner step until null, then
  0x2c749fb passes rsp+0x30 to [0x2c8c7e0,0x2c8c851). The following
  call passes rsp+0xc0 elsewhere. This separates the remaining input
  from the second collection and from the later reuse of rsp+0x30
  as a return vector.
- FDE 0x1190720 covers the 113-byte destructor. Tag 2 calls 0x2500da0
  on +8 then frees capacity times 48 through slot 0x64df4a0. Zero
  capacity bypasses this on both ordinary and exceptional paths.
  Other tags tail-call 0x2481490.

## Implementation and comparison

[rows.rs](rows.rs) models an owning deque or tree iterator over a
20-byte key and an inner tree with eight-byte keys and zero-size values.
The inner BTreeMap is a layout representative. BTreeSet and domain
newtypes remain possible. The source reuses the MIT allocator adapter
from the round-outcome-map probe. The two profiles below each compile
twice. No probe, node or visor is executed.

| Role | VA | Raw | Equal outside RELA | LSDA bytes |
| --- | --- | --- | --- | --- |
| Remaining rows | 0x2c8c7e0 | 93/113 | 93/93 | 12 |
| Deque drop | 0x2500da0 | 597/632 | 596/596 | 48 |
| Second slice guard | 0x24b10d0 | 260/276 | 260/260 | 28 |
| Inner map drop | 0x2476150 | 135/139 | 135/135 | unchecked |
| Tree iterator drop | 0x2481490 | 797/821 | 797/797 | 16 |
| Outer dying_next | 0x24432e0 | 906/938 | 906/906 | 20 |
| Inner dying_next | 0x2444c50 | 802/834 | 802/802 | 20 |

All seven complete STT_FUNCs equal the corresponding full FDE extents
after placement. Fields are four-byte PLT32, GOTPCREL and PC32 with
addend -4. The script checks compiler Location paths, lines and columns,
the three dynamic slots and, for six rows, FDE instructions excluding
trailing zeros and the LSDA bytes above. The register-indirect calls in
0x2481490 use the deallocation slot loaded at 0x24814be. The five-unit
profile with import limit 40 supplies the first four rows. Its tree
drop and inner step are only 729 and 615 bytes. Two units supply the
last three, with a 230-byte parent. In the latter profile the tree
destructor is emitted as drop_in_place for the owning iterator.
This is a cross-profile comparison. The exact original partition,
single-build closure, CIEs and unwind and allocator runtime bodies
remain open.

## Controls and limits

Only 0x2c8c7e0 adds a rust-core dependency window. No first-party
or gate change. Of 977 equal-size FDEs, six match outside RELA.
The five alternatives all differ in their ring and tree destinations.
Changing the key to 32 bytes makes a 56-byte row and a 105-byte
destructor. The placement checker rejects six opcode changes and
each of 40 operand changes across the six framed comparisons.
[compiled.json](compiled.json) preserves bytes, controls, exact
addresses, input hashes and caller anchors. [offline.log](offline.log)
records both builds' flags. body.bin is the unplaced parent alone.
Next follow 0x2c72b86 to establish the relation between each outer
key and the collection at rsp+0xc0.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2). The verifier uses the round-return packet's
object, frame and tail-call checks.

```sh
D=research/work-items/RE-009-node115-abci-round-input
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay18b.log
cmp "$D/offline.log" work/replay18b.log
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
