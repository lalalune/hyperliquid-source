# RE-012 #3921 grouped tree positions

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base debfccaeca67fdaaec58848483cda0f9169670d2.
Previously the grouped producer stopped at Stop::Tree. The independent MIT
grouped.rs now uses one validated Tree for collection, adjustment and
the final response byte. No changes to dependencies or lockfiles.

## Reproduce

From root on Linux x86-64 with Python, Capstone, binutils and rustc
(versions in offline.log), only newly built Rust runs.

    p=research/work-items/RE-012-position-integer-115
    python3 "$p/grouped-tree/check.py" | cmp - "$p/grouped-tree/offline.log"
    head -n 209 "$p/grouped-tree/offline.log" | diff "$p/grouped-response/offline.log" -
    rustfmt --edition 2021 --check src/node115-position-integer/grouped.rs "$p/grouped-tree/driver.rs"

The diff is only the grouped.rs digest. Historical controls retained.
The driver extends the sibling grouped-response driver. The sibling
grouped-flat compare routine builds edition 2021 rlibs at opt 0 and 3.
Unused variable warnings during deliberate mutations are expected.
make doctor reported analysis ready, exact rebuild unavailable.
make catalogue-check reported unrelated stale README.md at base.

## Evidence

offline.log contains ELF VA bytes, readelf FDEs, relative slots and
focused objdump -dw -Mintel excerpts. Both calls into 0x2c7fd80 and
all 486 producer instructions rechecked by grouped-response. At
0x2f06444 the tree descriptor yields root, conditional count and height.
The two iterator states feed 0x2ee49a0 at 0x2f065d1. Its 0x2ee4ec0
parent walk uses +0x160, +0x1c0 and +0x1c2, advances via child i+1
at +0x1d0+8*i and includes the separator key at +0x168+8*i.
The adjustment at 0x38b5570 climbs through zero edges to use the
previous 32-byte value. The final tree call at 0x2c802b8 goes to
[0x3913c60,0x3913e15), also climbing parent edges. RDX+24 supplies
the response byte. See grouped-flat for the included adjustment
and grouped-response for the different final upper limit.

## Implementation and comparison

For strictly ordered unique u64 keys, repeated inclusive predecessor
with checked decrement then reversal gives in-order rows. The flat
continuation takes those rows with head zero. Final lookup still
uses the original tree. Supplied root and height bindings must be
authentic. Count disagreement is a host admission failure, including
nonzero count on null root. No native malformed behavior inferred.

The oracle filters ordered tuples before Rust builds six-way trees
with 5, 35 or 215 entries or a missing root. The middle key 800000
is a root separator in both internal shapes. Both builds match all
3072 outputs including 660 hits, 528 misses, 672 count rejections,
468 responses with range 7 and 288 with range 79. Six negative
builds differ including removal of root entries and a lost reversal.
Prior 12096 flat results and nine mutation counts reproduced.

## Results and limitations

Logical comparison only. No placement, masks, ABI identity, native
allocator behavior, timing, diagnostics, external helper resolution,
serialization or gate claimed. Next follow the tag-2 skip and vector
writes around the two producer calls.
