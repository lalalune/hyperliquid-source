# RE-012 #3921 · How are nonzero-DEX open orders collected?

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base e5b1f44c60. Static ELF VAs with exclusive ends.
Both comparisons are dependency windows. Neither adds first-party bytes.

## Evidence

The [per-DEX reader](../RE-012-info-dex-orders-115/) calls
0x2351960 at 0x2c6f41b on the nonzero branch. At 0x2351977 the
collector reads the remaining count at +96. Zero goes directly
to the empty vector and cleanup. Otherwise it decrements before
asking 0x22b5310 for the first item at 0x2351992. The niche
0x8000000000000000 also takes the empty path. A limit of one
with an available item requests 672 bytes for four 168-byte rows,
stores one and stops without calling the second step at 0x2351b6f.

With more remaining, the pointer differences for the optional
iterators at +32 and +64 give the lengths of already available
ranges. The code shifts by three and multiplies by
0xcf3cf3cf3cf3cf3d, the inverse of 21 modulo 2^64. This is exact
division by 168 for valid pointer distances. The sum clipped to
the remaining limit gives the lower hint h. The initial capacity
is max(4, h+1). At h=3 it is still 4, at h=4 it is 5. Above
floor((2^63−1)/168)−1 the branch at 0x2351a71 falls through to
allocation error handling. At capacity the later call at 0x2351c1d
requests one plus the clipped hint, with alignment 8 and size 168.

An unwind from reserve reaches 0x2351cc5 and drops the pending
row via 0x230af10. An unwind from the later next call enters at
0x2351cd7 without that row drop. Both reach 0x2351cdf, calling
0x230c250 on the iterator, then 0x2351ce9 to drop the partially
built vector through 0x23107f0. The iterator destructor tests
+32 and +64 separately, calling 0x28287a0 for the first and
tail jumping for the second. A throw during the first release
lands at 0x230c289, tests the second again and resumes. A second
throw instead reaches the cleanup panic via 0x64df4c0.

## Independent compilation

The [build](build.sh) uses the MIT per-DEX query projection
unchanged, including the two external market boundaries. Two
codegen units in the rlib and five in the ThinLTO archive put
the nonzero collector in a unit where the allocator can specialize
on its callers. Compiling this probe alone yields 999 bytes and
omits the explicit alignment and stride arguments. The
[additional Vec<u8> reserve caller](reserve.rs) makes the allocator
serve two layouts. Both arguments reappear and the complete
collector matches after placement. The extra caller is a compilation
control. It has no query role or claimed counterpart. The prior
eight-unit build produced 988 bytes. These results do not recover
the original build partition.

| FDE extent | Dependency | Raw | Fields | Placed | Equal-length candidates |
|---|---|---:|---:|---:|---:|
| 0x2351960..0x2351d52 | rust-alloc | 916/1010 | 26 | 1010/1010 | 21 |
| 0x230c250..0x230c2ad | rust-core | 76/93 | 5 | 93/93 | 189 |

[census.py](census.py) resolves the two post-ThinLTO STT_FUNC
symbols through the reader and collector relocations. Only the
four bytes of each PLT32 or GOTPCREL field are masked for candidate
selection. One match each. Destination minus four minus field VA
places every field. All bytes then agree. All 31 destination shifts
by one and all 979 one-bit changes outside fields fail. The CIE at
0x103d604, both complete FDEs at 0x10fb1e0 and 0x10f439c, and the
112- and 28-byte LSDAs at 0x211c58 and 0x20dea4 agree after placing
the exception references. The two tables contain 17 and 4 sites.
The verifier checks the personality and panic slots, allocator and
memcpy bindings and unwind stub. No vtable call appears in these roots.

[census.json](census.json) preserves both raw comparisons and
uncredited helpers. This build emits 664 versus 538 for the next
step, 127 versus 142 for reserve and 600 versus 587 for the chained
collector. The next step was already placed separately. The three drop symbols place at four linked addresses.
The 297-byte object places at both 0x230af10 and 0x277fc00 with
253 raw bytes equal each. Both recurse to 0x230af10. The 194-byte
iterator drop at 0x28287a0 calls 0x277fc00 and the same-size vector
drop at 0x23107f0 calls 0x230af10. Each has 170 raw bytes equal.
These placements use two destinations for one object symbol. They
confirm the linked call graph locally but do not establish unique
type identity or a single consistent link. All four already have
registrations and receive no credit here. The branch for DEX zero, its collector and whole
component identity remain open. Next isolate the placement of the
allocation failure block in 0x2379b70. No gate changes.

## Reproduce

From the repository root on Linux x86-64, use rustc 1.95.0,
locked offline allocator dependencies, Python 3, Capstone,
pyelftools and GNU ar. Use fresh output directories. The archive
is for static comparison only. [offline.log](offline.log) records
versions and two builds. No captured program runs.

```sh
set -eu
p=research/work-items/RE-012-info-perp-collect-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
for d in work/i87/E work/i87/F; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
for f in work/i87/E/{shared,alone}/top.rows*.o; do
    cmp "$f" "work/i87/F/${f#work/i87/E/}"
done
```
