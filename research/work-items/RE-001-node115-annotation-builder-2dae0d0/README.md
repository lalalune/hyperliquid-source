# RE-001 #3906 · One PerpDex annotation constructor for five readers

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bdc063a100, static analysis only. The
[previous visitor packet](../RE-001-node115-perp-annotation-27fe5b0/)
compared the constructor as a helper. This comparison binds five
readers to it and isolates the collector's first difference. The
only new registry entry is [0x2dae0d0, 0x2dae27c), ELF virtual
addresses, complete FDE 0x11a36e8.

## Observations

All five callers reach the same value destructor at 0x230ac20 and
vector cleanup at 0x2775140. [annotation.py](annotation.py) checks
each E8 and its displacement within the caller FDE.

| Reader | Constructor call | Value drop | Vector drop |
|---|---|---|---|
| 0x27a1da0 | 0x27a2073 | 0x27a2133 | 0x27a21af |
| 0x27a3a60 | 0x27a3c7f | 0x27a3c33 | 0x27a3cf9 |
| 0x27fe5b0 | 0x27fe876 | 0x27fe913 | 0x27fe984 |
| 0x28051c0 | 0x2805418 | 0x28053c3 | 0x280548e |
| 0x281a080 | 0x281a341 | 0x281a3d3 | 0x281a44c |

Two parent readers at 0x19fd1b0 and 0x1ee7330 load the
`perp_to_annotation` field next to the PerpDex derive label at
0x5ca0c6 and 0x5d3781. Dispatch through 0x1c28a60 and 0x2d5c5d0
leads to 0x27fe5b0 and 0x28051c0. The cap at 0x27fe5da is
floor(1 MiB / 120), and the vector cleanup scales by 120 at 0x2775179.
These observations support the Perp/Annotation model. The shared
SmallMap constructor compares the count to 64 at 0x2dae174,
collecting a tree above that limit. No complete PerpDex type claim.

## Comparison

Two clean four-unit builds of [the typed Rust harness](../RE-001-node115-perp-annotation-27fe5b0/src/lib.rs)
give 386/428 raw bytes, 384/384 outside eleven PLT32 and GOTPCREL
fields of four bytes each with addend -4. One relocation-qualified
function, zero raw-identical. The CFI and 44 LSDA bytes agree and
the personality reference resolves through 0x64efa28. The comparator
checks each destination, rejects both one-byte shifts, and verifies
that flipping a bit at every byte either fails byte comparison or
changes a checked destination. This covers the 64/65 boundary.
[census.json](census.json) and [bodies.bin](bodies.bin) preserve the
comparison and source bytes. [offline.log](offline.log) includes the
unmasked hashes, displacement values and negative results.

Four units also reproduce value drop, shrink (0x24d11e0), insertion
sort (0x26d2c80, 354 raw-identical bytes), vector drop (0x2dd7cb0)
and deque cleanup (0x2ddd150). At eight units the stable sort entry
behind 0x64e8608 matches 0x3703c70 (221/252 raw, 245-byte miss at
four units). The collector sort at 0x36e39c0 also passes masking but
calls 0x3e59970 instead of 0x3e8a600 at displacement field +180.

## Collector gap

0x23ac460 is 380 bytes versus 3,784 at four units. The eight-unit
objects have no separate matching collector symbol. [row.rs](row.rs)
and [retain.rs](retain.rs) add the annotation constructor to the compact
roots and retain their addresses through a ten-unit rlib and a four-unit
ThinLTO link. The collector is now 405 bytes. Its first 357 bytes agree
outside seven fields, 330 raw and 329 outside. The resolved Vec
conversion at 0x22c5af0 and bulk tree construction at 0x1d03e90 match
their complete extents. Both the collector and builder use the same
insertion sort. At +357 the object starts a cleanup with 48 89 c3 and
the target has eb 00. The target calls 0x2428850 then _Unwind_Resume.
The log preserves both tails. The collector and supporting helpers
receive no credit. Deeper calls, allocator, panic handling, complete data
and vtables, final link and identity remain open. Next test whether the
unwind behavior of vector drop accounts for those extra 25 bytes.

## Reproduce

Linux x86-64 at repository root with rustc 1.95.0, Python, pyelftools,
capstone and binutils. [check.sh](check.sh) uses the existing offline
lock, saves the post-ThinLTO objects for each profile and calls
[link.sh](link.sh). No binary is executed. For replay from existing
outputs, pass the parent holding 1-main, 1-control, 1-link and their
second-build counterparts.

```sh
p=research/work-items/RE-001-node115-annotation-builder-2dae0d0
bash "$p/check.sh" >work/annotation-replay.log
cmp "$p/offline.log" work/annotation-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x2dae0d0 --stop-address=0x2dae27c artifacts/node/115/hl-node
objdump -d -M intel --start-address=0x23ac460 --stop-address=0x23ac5dc artifacts/node/115/hl-node
```

Regenerate with `python3 "$p/annotation.py" OUTPUT/1 --write` using
the first build prefix. Register via
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`,
then run `make catalogue` and `python3 tools/byte_window_overlaps.py`.
