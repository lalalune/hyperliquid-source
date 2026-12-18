# RE-001 #3929 · The second BookOrder Option<Tif> call path

Linux x86-64 node #115, ELF virtual addresses, exclusive ends.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry reference `b63d78672951b554b8b8351e228a617755ccd626`.
Static analysis and independently authored Rust. No target or probe execution.

## Evidence

The [earlier probe](../tif/README.md) found a second table pair but did
not reconstruct the calling specialization. The reference catalogue's
`node115-i3929-hse-23209b0` differs outside relocations at +18, the
immediate in `cmp byte ptr [rdi],5`. It has 301 raw and 299/300 unmasked
bytes equal. There is no registered window at 0x25eacf0 in that snapshot.

The BookOrder roots at 0x2329ea0 and 0x232a160 reference 0x642da20
at 0x2329f75 and 0x232a235. This header matches the Rust Option trait
object's null drop, one-byte size and alignment. Method slot 0x642da38
points to 0x23209b0. Exactly two .text FDEs match the caller outside
object relocations. Both call their own reference Debug body twice.
The calls at 0x2320a48 and 0x2320ab9 land at 0x25eacf0. The other
caller, 0x51002f0, calls 0x51ad190. No cross-credit between copies.

| ELF extent | Rebuilt function | Raw equal | Equal outside relocations |
|---|---|---:|---:|
| 0x23209b0..0x2320b00 | Option Debug | 302/336 | 300/300 |
| 0x25eacf0..0x25ead1f | Tif reference Debug | 40/47 | 39/39 |
| 0x1686bd0..0x1686e46 | PadAdapter write_str | 626/630 | 626/626 |
| 0x1686b70..0x1686bcf | PadAdapter write_char | 91/95 | 91/91 |
| 0x168aa10..0x168aa23 | PadAdapter write_fmt | 11/19 | 11/11 |

[Raw comparisons](comparison.json) retain full bodies, symbols and all
15 four-byte masks from the objects (12 PC32, two PLT32 and one GOTPCREL,
addend -4). No operand placement. Both PLT32s name the separately compiled
reference formatter. Its length table at 0x5f2648 and relocated pointers
at 0x6433d50 reproduce all five Rust names and lengths. The caller's six
literals match. The remaining PC32 leads to 0x64078f8, whose header and
three relocated methods match the PadAdapter table. Both indentation
references lead to four spaces at 0x45a128. The write_fmt method points
back to the table and uses GOT slot 0x64df6f0 for 0x1680500, registered
as core::fmt::write. The latter body was not rebuilt here.

Each compiler FDE is selected by a PC32 entry in .rela.eh_frame targeting
the function section. The CIE bytes match exactly. FDE length, range,
augmentation and instructions match after excluding only the CIE pointer
and initial PC at offsets 4..12. See the five raw pairs in comparison.json.

## Inference and limits

The discriminant, two calls, both tables and object header support
Option<Tif> with a niche value of 5. They also support treating
0x25eacf0 as one distinct orderbook instance beyond a generic dependency
boundary. Retain the [provisional 619](../tif/README.md) allocation,
counting this address once. Including packet comparisons on that frozen
basis gives 226 raw, 389 relocation-only and four open. This adds no
registry rows. The caller and three adapter methods are dependencies.
The other writer is dynamic and the enclosing roots are still subject
to placement review. Full scope, runtime dispatch and identity remain
open. Next trace the formatter argument supplied by the BookOrder callers
to identify the concrete unpadded writer.

## Replay

Run from repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU ar 2.42 and rustc 1.95.0 (59807616e).

```sh
p=research/work-items/RE-001-node115-l1-ownership/pair
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The script builds optmod.rs twice as a static library with -O, ThinLTO,
four codegen units and overflow checks. Keeping the reference and Option
users in separate modules yields a pair of codegen units with explicit
calls. With one unit the caller measures 326 bytes. Each of 1,127 single
bit flips tests one byte position. Exactly 60 positions escape the raw
mask check. A changed call displacement survives masking but fails the
destination check. Dropping the pointer-table PC32 mask fails comparison.
