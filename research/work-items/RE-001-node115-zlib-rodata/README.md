# RE-001 #3929 · zlib static tables and literals

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, native-libraries dependency. Repository base
`6d14818757521dae866a98111cef91987d2bd086`. Which zlib constants and
switch destinations can be checked using the registered functions?

## Evidence

The [source link](../RE-002-node115-zlib-source-link/README.md) established
a 7,348-byte table block and 38 merged fragments. This replay reproduces
the pinned libz.a, all three earlier link outputs and the 35 raw-equal
function hashes. It decodes 70 RIP-relative references from 14 consumers,
checks the 31 signed switch cells against instruction starts in inflate
and registers 31 disjoint raw-equal data windows. All .rodata addresses
are ELF VAs and equal file offsets in #115.

[Records](records.json) give the member sections, sizes, preceding fill,
case targets and references as consumer VA, instruction VA, raw bytes and
relocation type. In [0x986340, 0x987ff4) the CRC, inflate, Huffman and
deflate tables occupy 19 sections with 103 bytes of internal fill. The
[compiled block](../RE-002-node115-zlib-source-link/linked-tables.bin)
is reproduced from the live input order and alignment. The CRC anchor and
merged fragment placement are inferred by the prior link. For the switch at
0x986b40 the LEA at 0x6305a48 is `488d3df11068fa`. Recompute each PC32
as the probe symbol VA plus RELA addend minus placed cell VA. The first
three cases reach 0x6306140, 0x6306730 and 0x6306160. The input at
0x987ea0 (extra_blbits) has no direct text xref here. Its inclusion rests
on the linked section order and full block comparison.

Thirty directly referenced [pool units](pool.bin) add 605 bytes, stored
in ascending VA order. For example the NUL-terminated diagnostic at
0x4333b9 has LEAs at 0x6305e02 and 0x630879a and is counted once.
Eight fragments without direct text references are excluded. The
[shard](../../data-windows/dep-native-libraries-zlib.json) accounts for
7,953 bytes, with no masks. One-byte shifts in both directions and one-bit
changes to the first, middle and last bytes fail for every window.

## Reproduce

Linux x86-64, Ubuntu GCC 13.3.0, cargo and rustc 1.95.0, bundled LLD 22.1.2,
binutils 2.42, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Use
cached locked crates, including libz-sys 1.1.22, zlib 1.3.1. Upstream
[zlib terms](../RE-002-node115-zlib-source-link/ZLIB-LICENSE) apply.
From repository root, build only the archive package from the existing
RocksDB probe and alternate lock. The [offline result](offline.log)
contains the input archive and pool digests. Use --register on the same
replay followed by make catalogue to register.

```sh
p=research/work-items/RE-002-node115-rocksdb-snappy-source-link
m=research/work-items/RE-002-node115-native-libs-wave2-census/rocksdb0210
l=research/work-items/RE-001-node115-zlib-rodata
dir=$(mktemp -d work/zlib.XXXXXXXX)
cp -R "$m/src" "$m/Cargo.toml" "$dir"
cp "$p/rocksdb-zlib131.lock" "$dir/Cargo.lock"
cargo +1.95.0 build --locked --offline --release -j1 --manifest-path "$dir/Cargo.toml" -p libz-sys
python3 -B "$l/replay.py" "$dir"/target/release/build/libz-sys-*/out/lib/libz.a >"$dir/log"
cmp "$l/offline.log" "$dir/log"
(cd "$l" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

## Limits

No captured execution or gate change. This does not recover unique
historical flags, library version, indirect consumers or other ELF sections.
Next check merged Zstandard pool units for shared references.
