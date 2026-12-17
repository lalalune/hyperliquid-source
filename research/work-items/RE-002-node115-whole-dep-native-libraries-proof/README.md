# RE-002 #3929 · Native codec dispatch in Linux x86-64 node #115

Foundation dependency evidence, native-libraries. Base commit 1ea8993f74015a72e62f4db038bac89fd5754044.
Target artifacts/node/115/hl-node SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All coordinates are unrebased ELF VAs.

## Result

The [initializer study](../RE-002-node115-zlib-init-callers/README.md) left caller identity open. The retained RocksDB builds identify the two callers as BlobFileReader::UncompressBlobIfNeeded and UncompressBlockData. This replay joins them to both encoder paths, the signed dispatch cells and the actual destination bodies. The four source-linked callers agree unmasked over 12,947 bytes. All 97 selected E8 calls land at 41 distinct symbol placements with 53,104 bytes of complete callee FDEs. 84 calls hit original census starts. The other 13 use seven later placements, including the three LZ4 free wrappers whose unlinked instructions alone cannot distinguish them.

| Caller | FDE start | Table VA | Cells |
|---|---|---|---:|
| BlobFileReader::UncompressBlobIfNeeded | 0x5db0df0 | 0x96dc18 | 8 |
| BlobFileBuilder::CompressBlobIfNeeded | 0x5e21b00 | 0x96ea44 | 8 |
| CompressData | 0x60e40e0 | 0x979c00 | 8 |
| UncompressBlockData | 0x616c010 | 0x97ba60 and 0x97bb64 | 65 each |

For each table, tags 1, 2 and 3 lead to Snappy, zlib and bzip2 respectively. Tags 4 and 5 split fast and HC LZ4 on encode and share a safe-continue decoder. Tags 7 and 64 converge on Zstandard. Three small switches compare 64 separately above the table limit. In CompressData the other high tags fall through a four-byte NOP at 0x60e413c before joining 0x60e4140. Both large tables have distinct tag 6 landings from the default, with no selected codec operation reachable there. The two tables switch entry addresses for 2, 3, 4 and 5 while retaining the same codec assignments. These are dispatch-local results. Cell zero can be bypassed by earlier branches.

## Evidence and limits

[Offline output](offline.txt) gives source units, call bytes, VAs, table hashes, control results and callee provenance. The verifier checks the pinned [source link](../RE-002-node115-rocksdb-snappy-source-link/) and [text tail](../RE-002-node115-rocksdb-snappy-text-tail/) against the target and decodes PC-relative FDE starts and ranges from .eh_frame using indexed record positions. It checks R_X86_64_PLT32 fields with addend −4 for the selected codec symbol prefixes and R_X86_64_PC32 table bases including the second table's +256 addend. It follows signed 32-bit offsets from each table base, requiring instruction boundaries. For each case it follows local direct branches, taking both conditional successors and assuming calls return. It compares the reachable core compression/decompression operations, excluding context management, sizing, version queries and cleanup. Each negative test replaces tag 2 with the valid tag 3 offset after authentication. All five fail the operation check.

Callee comparison uses original raw census objects for four matches and retained linked builds for 37. No new compiler run or masks. The [vendor](../RE-002-node115-vendor-census/) and [wave 2](../RE-002-node115-native-libs-wave2-census/) native subsets across all ten members give 8,979 rows summing to 6,315,863 bytes. Only 617 raw source bodies equal the ELF before placement. 544 rows list multiple version candidates. These counts describe those two inputs only. The replay checks both hashes and raw equality for every row, without attempting to resolve all remaining relocation differences.

The vendor inventory and build provenance agree with the ELF on five family directory names and no matching z_forks directory. Private patches remain possible. The probe lock checksums in the log describe the caller build. In particular its LZ4 1.10.0 and Zstd 1.5.7 dependencies cannot establish the linked providers. The [LZ4](../RE-002-node115-lz4-source-link/) and [Zstd](../RE-002-node115-zstd-source-link/) placements use lz4-sys 1.9.4 and zstd-sys 2.0.13+zstd.1.5.6. Matching bodies can be shared across releases. The original lock, private behavior, indirect edges, exception paths and runtime feasibility remain open.

Coordinator candidate is the five-table dispatch relation (154 cells, 616 bytes) and 97 call edges. Existing text and read-only placements overlap this evidence. No incremental byte credit, gate change or whole-family equivalence claim.

## Offline replay

Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32. From the repository root with the FDE index present, run

```sh
p=research/work-items/RE-002-node115-whole-dep-native-libraries-proof
python3 "$p/verify.py" >work/native-replay.txt
cmp "$p/offline.txt" work/native-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No captured binary execution. The verifier reads existing licensed build evidence in place.
