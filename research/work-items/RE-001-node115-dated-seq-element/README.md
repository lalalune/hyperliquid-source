# RE-001 #3929 · Sequence element for a dated transaction at 0x531d2b0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4f21bec70d. The S3 residual has no neighbour attribution.
Does the outer element writer belong to rmp-serde, and does it use
the previously compared dated pair on its buffered path?

## Evidence

In ELF virtual addresses, FDE 0x13444e4 covers the 940 bytes of
.text at [0x531d2b0, 0x531d65c). [check.py](check.py) decodes
the following edges from FDE starts. The 0x52e0e50 sequence calls
the element at 0x52e157e and 0x52e18fd. The loop advances rbp by
0x160 at 0x52e1912. The element delegates to
[0x530ffc0](../RE-001-node115-dated-signed-pair/) at 0x531d2f5.
On success the buffered count at +32 is compared to u32::MAX
at 0x531d30e. Overflow selects the Location at 0x64a46c8,
rmp-serde/src/encode.rs line 525 column 17. The target and object
agree on line and column. The build paths differ.

On the other output path the header store at 0x531d34a writes 0x92.
The tuple element at 0x53213e0 calls 0x5307510 at 0x53214c6.
That formatter loads 0x54 (T) at 0x5307581. At 0x531d397 the caller
advances r15 by 16. Two paths call 0x5acd160 and then GOT
0x64e22c0, whose RELATIVE addend is 0x176a1f0. One path calls
0x5b63fb0 to serialize the converted value. Both paths and the cleanup
call 0x5b1ccc0. These destinations and the 352-byte stride support
the dated signed transaction interpretation from the paired writer.

## Implementation and comparison

The selected symbol is SerializeSeq::serialize_element on
rmp-serde 1.3.0 MaybeUnknownLengthCompound. Allocation foundation,
dependency vendored-crates. [element.rs](element.rs) adapts the
dated pair probe. Three u32 words model only the timestamp layout,
with the signed input at +16. The wire record models field offsets.
The clone, conversion and drop boundaries remain external.
No key, input transaction or runtime execution is involved.

[build.sh](build.sh) adapts the [row probe](../RE-001-node115-row-pair-elements/).
It uses locked TWAP dependencies, disposable copies of rmp 0.8.14 and
rmp-serde, a public FallibleWriter, explicit collection loop, separate
tuple length instance and inline hints. The Rust 1.95.0 ThinLTO probe
uses six codegen units, checked arithmetic, import limit 100 and an
extra LLVM codegenprepare pass. Omitting that pass gives 940 bytes
with three fixed mismatches at offsets 755, 759 and 760 in the
finish_grow result comparison and branch. Four units with the pass
give 929 bytes. A chrono::NaiveDateTime trial with the extra pass
hit SIGILL inside LLVM CodeGenPrepare. The retained layout probe
makes no timestamp serialization claim.

[objects.bin](objects.bin) and [records.json](records.json) retain
the compiler bytes, both body hashes, edges, masks and helper checks.
866/940 bytes agree raw. All 852 bytes outside the 14 PLT32, seven
GOTPCREL and one PC32 fields agree. Each field is four bytes with
addend -4. Destinations come from #115. All 16 decoded CFI rows
and 64 LSDA bytes at 0x3a33e4 agree. [offline.log](offline.log)
records 1,005 rejected controls covering one bit in each code and
exception-table byte plus truncation.

The buffered pair, tuple end, finish_grow and reserve helper agree
outside their own fields. Six direct helpers differ in extent.
No helper credit, independent link, physical unwind encoding, data,
vtable or identity gate claim. Next isolate the 298-byte timestamp
element 0x53213e0 and check its existing registration before reuse.

## Reproduce

Linux AMD64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU readelf 2.42. Initial capture uses --record then --register
and make catalogue. Replay normalizes compiler symbol suffixes.

```sh
set -e
p=research/work-items/RE-001-node115-dated-seq-element
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/dated-a work/dated-b; do
    python3 -B "$p/check.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
