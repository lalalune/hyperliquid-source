# RE-012: direct dword stores at the node #115 gossip cache offsets

- Component: `node-runtime`; bounded continuation of [issue #3927](https://github.com/lalalune/hyperliquid-source/issues/3927) and [the mtime precision packet](../RE-012-node115-gossip-mtime-precision/README.md).
- Question: across the complete linked `.text`, which unwind-described ranges contain direct `mov DWORD PTR [base+0x80|0x84|0x88], register|immediate` instructions, and which ranges write all three offsets through the same base register?
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`; coordinates are original ELF VAs before load bias.
- Source baseline: `a9158912bfe769f3c44ba0b6a5303a0319e82038`.
- No captured code was executed or emulated. This packet does not claim a complete memory-write or alias census.

## Result

The scanner disassembles the full `.text` section (83,719,936 bytes), selects only the stated direct dword-store form, excludes `rsp` and `rbp` bases, and checks every reported instruction byte and boundary against the pinned ELF and Capstone. It finds **191 direct stores across 141 FDEs**, in **155 FDE/base-register groups**. Four groups write all three offsets through one base register:

| FDE interval | Base | Direct stores | Existing target evidence |
| --- | --- | --- | --- |
| `0x57d2f80..0x57d329b` | `rbx` | `0x57d317f`, `0x57d3189`, `0x57d3192` | The previously mapped gossip reload owner stores its three-word cache tuple here. |
| `0x161fa20..0x161ffb1` | `r14` | `0x161fde5`, `0x161fdf0`, `0x161fe86` | The RFC2822 packet identifies `+0x80/+0x84` as minute fields and `+0x88` as the seconds-present flag in its parsed-fields record. |
| `0x6211a10..0x621200c` | `r9` | `0x6211af5`, `0x6211b1d`, `0x6211ced` | The Zstandard packet identifies this as the Apply worker operating on compressor parameters. |
| `0x6305940..0x6307c34` | `r15` | `0x6306843`, `0x630684a`, `0x6306851` | The registered byte window identifies this complete FDE as the `libz-sys 1.1.22` `inflate` dependency. |

Thus, among this exact direct-store form, the only full three-offset group previously identified as the gossip reload owner's cache is the owner FDE already documented in the mtime packet. The other three groups belong to separately mapped parser/compressor/dependency contexts. Matching offsets alone do not prove two stores share a receiver; these cross-packet identities are credited context, not newly inferred types.

## Evidence and reproduction

`sites.tsv` retains all 191 matched instruction rows with bytes, base, displacement, source operand, FDE extent and FDE-body SHA-256. `groups.tsv` gives the 155 FDE/base aggregates, and `objdump-candidates.txt` preserves the candidate disassembly lines. `offline-log.txt` records the exact environment, verification commands and outcomes. The collector re-runs a whole-`.text` GNU-compatible objdump scan and then validates each candidate against the ELF bytes, its containing FDE and a Capstone decode.

```sh
python3 research/work-items/RE-012-node115-gossip-cache-direct-store-census/scan.py --write
python3 research/work-items/RE-012-node115-gossip-cache-direct-store-census/scan.py
python3 -m unittest tests.test_node115_gossip_cache_direct_store_census -v
(cd research/work-items/RE-012-node115-gossip-cache-direct-store-census && shasum -a 256 -c MANIFEST.sha256)
```

The retained run used Python 3.14.3, GNU objdump 2.47.20260726 and Capstone 5.0.7 on macOS arm64. The generator's records do not include host tool-version strings, so the authenticated candidate rows are reproducible with the repository's Linux CI tool versions. The full `.text` scan relies on `objdump`; Capstone independently validates each selected instruction. Candidate site omission is a negative control.

## Limits and next step

This census excludes writes through pointer aliases, indexed/base-plus-index addressing, wider or byte stores, bulk copies, helper calls, indirect dispatch and memory effects outside the disassembled section. FDE extents are unwind-described ranges, not guaranteed source-function boundaries. Therefore the result **does not establish every writer to the cache object**, prove runtime reachability, or show a defect. No source implementation or component completion gate is claimed. Next, resolve whether a non-direct write or alias path can reach the cache owner before drawing a complete writer conclusion.
