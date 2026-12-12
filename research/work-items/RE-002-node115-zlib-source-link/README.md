# RE-002 · libz-sys 1.1.22 and zlib 1.3.1

The Linux x86-64 node #115 ELF has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The independently compiled zlib archive from the [RocksDB build](../RE-002-node115-rocksdb-snappy-source-link/README.md)
reproduces all 47,465 consecutive bytes of [0x6300c10, 0x630c579).
There are 35 complete functions covering 47,230 bytes plus 235 bytes of linker
alignment. Before placement 46,482 function bytes agree. Of 32 original
[vendor entries](../RE-002-node115-vendor-census/census.json), 11 were
already exact. The remaining 21 now match. The FDEs for adler32, crc32 and
zmemzero are additional disjoint entries. The rebuilt CRC, Huffman and jump
tables with their alignment reproduce another 7,348 bytes at 0x986340.
Those bytes and code alignment are excluded from the function totals.

## Placement and controls

The ten public roots in [the report](linked-comparison.json) are a reachability
hypothesis. LLD discards unreferenced sections and places the output at the
first registered FDE. Every surviving source symbol must have the original
object size and agree with the start and end of a target FDE. The complete
start set must coincide. The replay checks the original unlinked hashes
where available. No target instructions are used as input to the link.

The unique aligned CRC table fixes the start of the ordinary read-only
sections. The script recomputes jump-table displacements from the probe
and uses the shortest interval containing each group of merged literals
to locate 38 fragments. Ten consecutive function pointers in dynamic
relocations locate the compression configuration at 0x64da160. The
memset and __stack_chk_fail calls use named PLT entries. All 247 code
relocations are assigned to source functions and the complete byte
sequences are compared with no mask. Exchanging the two checksum
destinations leaves 78 unequal bytes. Every function fails a one-bit
mutation, using a relocation field where possible.

These observations support this particular linked range. They do not
establish unique source versions, unused archive members, original
build flags or dynamic provider files. The captured binary is never run.
The upstream code retains the [zlib license](ZLIB-LICENSE).

## Offline replay

Use the pinned archives and Linux x86-64 Ubuntu GCC 13.3.0, binutils 2.42,
Cargo and rustc 1.95.0, LLD 22.1.2 and Python with pyelftools 0.33.
After the [locked build](../RE-002-node115-rocksdb-snappy-source-link/README.md)
in the same shell, run

```sh
p=research/work-items/RE-002-node115-zlib-source-link
python3 -B "$p/rebuild.py" "$out"/rdb/release/build/libz-sys-*/out/lib/libz.a
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The independent archive rebuild and offline comparison produced

```text
f0e5c97539d8776688bdd5a76ce94343d039145320c9c27cff0299cd3befbf8a libz.a
ff847a9b469767f6711ab0c38454a21672b5175f3bb474fd687c47fc36800811 linked-code.bin
8818bd1e9f36c63cd76218fdbdb063f2d7cc9bec555eb8d2300ddf8c6ea7f281 linked-tables.bin
e1b1299e9303b06903c621a09bf8d5e0857beef3eeb9d1dcedc1d5494bdecd58 linked-comparison.json
```
