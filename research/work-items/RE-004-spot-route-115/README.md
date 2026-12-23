# RE-004 #3908 · When does the paired spot route return an order?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 176dfdc5d1. Static comparison of one complete first-party
function and five previously registered dependencies. No gate requested.

## Reproduce

Run from the repository root on Linux x86-64 with the two locked Cargo
dependency sets cached. The driver prints the lockfile hashes, rustc 1.95.0
(LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 versions.
Only the independently authored Rust tests run. The ELF is read as data.

```sh
p=research/work-items/RE-004-spot-route-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d19aa0 --stop-address=0x3d1a065 "$elf"
objdump -d -Mintel --start-address=0x58688c0 --stop-address=0x5868acd "$elf"
objdump -d -Mintel --start-address=0x5b03bb0 --stop-address=0x5b04121 "$elf"
readelf -Wr "$elf" | grep -E '64e6428|64e4ee8|64df508|64df4a0|64df620|64ee178'
```

[offline.log](offline.log) is stdout from the initial replay with
`--write`. [census.json](census.json) holds both bodies, hashes, raw
comparison counts, symbol bindings, same-size candidates that match
outside relocations, unwind data and negative results. [bodies.bin](bodies.bin)
is the unlinked rustc route body. Registration uses `python3 -B "$p/census.py"`
and `make catalogue` after verification.

## Observations

Coordinates are ELF virtual addresses with exclusive ends. Calls at
0x58689c3 and 0x5b03f1d use GOT 0x64e6428, relocated to 0x3d19aa0.
FDE 0x12598f0 covers 0x3d19aa0..0x3d1a065. The entry uses RDI for the
result, RSI for metadata, RDX for a 648-byte input and RCX for a nullable
pointer. The code at 0x3d19ab7..0x3d19adb loads +592, +644 and +600
from input and tests +600 before indexing. If zero, the result is tag 3
with byte 9 at +8. Bounds failures address 0x6476678, which resolves
to l1/src/spot_meta.rs at line 590 column 25.

The input index selects a 32-byte row. At 0x3d19b0b its first word feeds
a tree search at metadata +512. A hit branches to the tag 2 return at
0x3d19e28. On a miss, two map lookups at +72 and +216 must succeed.
Each has empty, singleton and hashed paths. The first value at bucket
+16 becomes the second key. The second singleton compares at +152.
0x3d19cfc..0x3d19d23 saves the original row's second word and calls
through 0x64e4ee8 to [0x3c06980](../RE-004-paired-quote-115/README.md).
A zero second result word forwards byte zero of the returned data as
the error. Success indexes the same table again.

At 0x3d19d76 the side bit flips. A null fourth argument skips adjustment.
Otherwise eight pointers at RSP+104..+167 carry the original side, balance
storage, flipped side, metadata, new row's first word, size, new price and
original row's second word. Calls at 0x3d19df0 and 0x3d19e00 pass the two
296-byte records through [adjustment](../RE-004-spot-map-115/README.md)
and [combination](../RE-004-spot-product-115/README.md). A failed
combination forwards its error. Both successful paths reverse the records
before 0x3d19fcf calls 0x449bbc0 with the new index, original 12 bytes at
+632, flipped side, new price and size. Its empty result becomes error 17.

### What the callers do with the result

At 0x5868978..0x5868984 the iterator loads metadata and the optional
balance argument from consecutive context words. At 0x5b03c45..0x5b03c76
the other caller saves context +8 in R12 and derives metadata by adding
144 to the pointer at +16. The saved balance goes through RSP+16 to RCX.
These loads alone do not establish whether the pointer is null.

0x5b03f2b..0x5b03f35 branches on the unsigned result tag. Below 2, the
code calls 0x5b13310 and writes a replacement beginning at object +8.
The 0x4e shuffle at 0x5b03fa8 swaps the price and index words back before
the store to +600. Both tag 2 and tag 3 skip this block and rejoin at
0x5b0409e. The subsequent comparisons at 0x5b040b3 and 0x5b040c9 can
still substitute the word reached through context +32 for a matching
word reached through +24. The two sites are at object +256 and +552,
exactly one record apart. A failed route therefore does not imply that
the surrounding object is unchanged. The meaning of those words and
the full caller remain unresolved.

## Reconstruction and comparison

[route.rs](route.rs) models a paired spot order. The field names, valid
side domain, ownership, two maps and set are inferred. The model assumes
disjoint mutable balance storage and live singly owned vector allocations
or the absent-capacity sentinel. It consumes the record pair once and
borrows the separate identifier. The single-word size wrapper preserves
the unsigned bit pattern. No signedness conclusion follows from this copy.
The two auxiliary insertion functions induce map monomorphizations. They
supply build context only. The driver uses four codegen units, optimization
level 3 and checked overflow. Both independent builds must agree.

Of three same-size text FDEs only the route matches. Raw agreement is
1,396/1,477 bytes. The 22 four-byte object RELA fields have addend -4.
All 1,389 other bytes agree. [verify.py](verify.py) checks operand
boundaries, PLT32 direct calls, PC32 locations and GOTPCREL references
against explicit destinations. Placement reproduces all 1,477 bytes.
CFI agrees without padding. The CIE personality reference resolves through
0x64efa28 to 0x5cad7b0 and is normalized for comparison. The 28 LSDA
bytes at 0x304178 agree. The landing pad at 0x3d1a052 drops the input
then resumes through the PLT. No explicit vtable call appears here.

| Supporting target | Raw agreement | Masked matches |
| --- | ---: | ---: |
| 0x47172c0 hash, two object aliases | 367/371 | 1 |
| 0x45927a0 hasher write | 471/471 | 2 |
| 0x3ed2180 first probe | 212/244 | 3 |
| 0x3ed2280 second probe | 212/244 | 1 |
| 0x3cf60e0 pair cleanup | 169/185 | 16 |

All five agree after placement and have matching unwind instructions.
The direct edges select these copies. No extra registry credit for any
helper, alias or twin. The final cleanup release at 0x3cf618b is a tail
jump. The route loads the memcpy slot once for two indirect register
calls in addition to its three indirect calls through memory.

## Controls and gaps

Moving the size read after the spot lookup produces another 1,477-byte
body with 25 differences outside relocations. The comparator rejects it,
every single-byte change and every one-byte destination shift. Nine Rust
tests cover layout, both bounds checks, the zero-price shortcut, exclusion,
missing keys, both sides, error precedence, record reversal and product
limits. The quote and adjustment doubles isolate the caller. Their scripted
writes and injected errors establish forwarding in the model only.

Local convert delegates adjustment to an external boundary and measures
63 bytes versus 1,201 at 0x46decb0. Local combine and checked measure
315 versus 310 and 349 versus 385. The two latter bodies match in the
separate product packet. This build leaves all three as linkage gaps.
The full quote implementation, external allocation, memcpy and unwinding,
data identity, exhaustive callers and whole-component equivalence remain
open. Next reconstruct the two record copies through 0x50a8b10 in the
caller at 0x5b03bb0 and integrate the adjustment body.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x3d19aa0; the harness had that code in `route.rs`.
It is now `Meta::spot` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The negative control now copies l1/ next to its edited route.rs. bodies.bin is byte-identical. census.json was rewritten with replay.sh --write: only the ThinLTO .llvm.<n> suffixes of four symbol names changed (that number hashes the module, which now has the spot_meta child module).
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
