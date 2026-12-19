# RE-009 #3923 · How does the root reach three 2048-byte arrays?

ABCI, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Non-UI. Reference 0c49ae0447 and the
[array comparison](../RE-009-node115-abci-root-array2048/README.md).
The hash reachability census lists 0x39168d0 without an owner.

## Observations

At 0x22a0e80 the tag-one branch advances the receiver by eight at
0x22a0eb8. With a missing first child the indirect call at 0x22a0ed3
uses 0x64e4d48, bound to the three-slot constructor 0x3916870. The
call at 0x22a0ef0 uses 0x64e4d50, bound to 0x39168d0. The other
274-byte caller at 0x4d3e890 uses the same two GOT slots at the same
offsets. Both caller contexts are retained in [census.json](census.json).

Indexed FDE 0xe38318 covers [0x39168d0,0x3916955). The pairs stored at
rsp+8, +24 and +40 hold receiver offsets 0, 0x810 and 0x1020. All use
0x646ecb0, a 2064/8 descriptor with no drop. The three one-element
slices go to 0x41adc70 at 0x391694b. Unlike the inner array, the
outer visitor passes no separate length child.

Descriptor +24 reaches 0x3714d60, whose own three children are two
8-byte fields at +2048 and +2056 followed by the byte array at +0.
The array supplies 2048 byte visits and one length visit. Both levels
of three-way grouping share the very same helper. The two array and
record constructors have many indistinguishable code copies. Their
specific addresses follow from descriptor relocations.

## Inference and limits

[triple.rs](triple.rs) uses three consecutive records as a layout
model. A tuple or named fields could have the same behavior. The
caller paths through ABCI root visitors and the shared typed descriptor
support ABCI attribution. Source names, the two word meanings, full
caller behavior and other users remain open. The test leaves record
the order of calls. No leaf algorithm or complete state root is claimed.
The allocator, slot drop implementation, personality binding at 0x5cad7b0
and whole ELF are beyond this comparison. No gate change. Next identify
the producer of the tag and the two trailing words.

## Evidence and controls

The checker compiles the preceding MIT array source and this extension
together. It retains the triple entry alongside the prior specialization
roots and follows the compiled vtable to the actual array method.
Two ThinLTO builds agree. [bodies.bin](bodies.bin) holds unplaced code
in records order. The joined array offsets refer to the array packet's
bodies.bin, checked byte for byte in both builds.

| Entry | Length | Raw equal | Equal outside RELA | Same-length FDEs | Matches |
|---|---:|---:|---:|---:|---:|
| 0x39168d0 | 133 | 126 | 125/125 | 357 | 1 |
| 0x3714d60 | 140 | 129 | 128/128 | 252 | 1 |
| 0x3714d00 | 81 | 73 | 73/73 | 227 | 85 |
| 0x3715ff0 | 77 | 69 | 69/69 | 244 | 160 |
| 0x41adc70 | 529 | 516 | 513/513 | 93 | 1 |
| 0x3716040 | 567 | 512 | 511/511 | 35 | 1 |
| 0x41ae280 | 347 | 337 | 335/335 | 86 | 1 |

Only 0x39168d0 is new. The 133 bytes contain a PC32 to the record
table at +15 and a PLT32 to the shared group at +124. All seven bodies
match after placement of 30 four-byte PC32, PLT32 or GOTPCREL fields
with addend -4. The verifier checks every destination and both absolute
method entries per table. CIE, CFA programs and LSDA agree modulo
trailing CFA padding on the three-child helper and unresolved personality
symbols on the two helpers.

Swapping the first two receiver fields still produces 133 bytes but
changes the body. Opcode corruption, short extents and altered displacements
are rejected. Debug and optimized Rust tests check wrong counts, 6153
leaf calls in order, reuse and stopping at the first byte of record two.

## Reproduce

Run at the repository root with the authenticated ELF and versions in
[offline.log](offline.log). Only local Rust tests execute. No linked
probe or captured binary runs.

```sh
d=research/work-items/RE-009-node115-abci-root-triple
mkdir -p work
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3916870 --stop-address=0x3916955 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22a0e80 --stop-address=0x22a0f92 artifacts/node/115/hl-node
bash "$d/run.sh" >work/triple.log
diff -u "$d/offline.log" work/triple.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial generation used run.sh --write followed by bash "$d/register.sh"
and make catalogue. Replay permits consistent rustc symbol hash changes.
