# RE-002 #3929 · libz-sys unwind placement in Linux x86-64 node #115

Tested on 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db against artifacts/node/115/hl-node SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet adds a static verifier, its offline record and a relative checksum manifest. Two disjoint foundation/native-libraries data candidates were uncovered in the base data catalogue. No registry or gate changes.

| Section | Half-open VAs | Bytes | Different bytes in standalone LLD output | After placement |
|---|---|---:|---:|---:|
| .eh_frame | 0x102ac74..0x102b56c | 2296 | 245 | 0 |
| .eh_frame_hdr | 0xca44bc..0xca45d4 | 280 | 280 | 0 |

## Inputs and placement

Neither [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json) nor [build provenance](../RE-002-build-provenance/provenance-115.json) contains libz-sys or zlib by name. The byte catalogue already credits all 47,230 function bytes in 35 rows. The seed list was empty. The [RocksDB comparison](../RE-002-node115-rocksdb-snappy-source-link/README.md) reports a 1.3.2 header mismatch for 1.1.31. The [zlib replay](../RE-002-node115-zlib-source-link/README.md) supplies the ten live roots, unlinked hashes and text placement for the 1.3.1 candidate. Its pinned report and entire 47,465-byte linked text digest are checked here.

We compile eight contributing C units directly from the published libz-sys 1.1.22 crate using the Z_SOLO configuration in build.rs. The verifier gives the exact flags and archive order. The upstream [zlib terms](../RE-002-node115-zlib-source-link/ZLIB-LICENSE) apply. All 35 raw object function hashes, live symbol ranges and standalone FDE ranges agree with the prior text attribution. This supports a compatible build. The reduced archive omits unused units and the standalone link ignores unresolved externals. It cannot identify the original Cargo graph, exact wrapper release, local forks, private modifications elsewhere or dynamic providers.

The preceding indexed function at 0x6300bb0 independently fixes the next frame and lookup positions. Its header entry and actual FDE at 0x102ac3c give the record extent and shared CIE at the beginning of .eh_frame. The probe CIE matches in full. Each selected source .rela.eh_frame field is R_X86_64_PC32 against its own text section with addend zero. The log lists object field offsets and complete generated FDE hex. Raw object records differ in 242 bytes. For each record in probe order we serialize the backward distance from field +4 to the shared CIE and the signed distance from field +8 to the linked function symbol. All other bytes come directly from GCC and agree with LLD. Each header pair uses signed offsets to the symbol and generated FDE from the header section base. We check the probe's own table independently, compare every target byte without masks and cross-check the index. No target instruction or operand is inserted into the build.

The single retained PLT32 relocation for inflate_fast in the probe has addend −4. Decoding inflate from its start confirms the E8 call and fall-through reported in [offline.txt](offline.txt). The source and target call bytes agree. At return PC 0x6305d72 the caller frame address is rsp+160, with RIP at CFA−8 and six saved registers through CFA−56. This checks one direct control-flow edge and its unwind state. It does not establish runtime reachability or exercise a stack walk.

## Offline checks

Stage [libz-sys-1.1.22.crate](https://static.crates.io/crates/libz-sys/libz-sys-1.1.22.crate) at work/libz/z.crate. SHA-256 8b70e7a7df205e92a1a4cd9aaae7898dac0aa555503cc0a649494d0d60e7651d is required before extraction. Use the existing work/index/node-115-fde.tsv, Ubuntu GCC 13.3.0, GNU ar, rustc +1.95.0 bundled LLD 22.1.2, pyelftools 0.32 and Capstone 5.0.7. No Cargo build or node execution.

```sh
p=research/work-items/RE-002-node115-dep-native-libraries-libz-sys-proof
python3 "$p/verify.py" work/libz/z.crate >work/libz/replay.txt
cmp "$p/offline.txt" work/libz/replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

After digest authentication the same comparison rejects changing the first r15 save factor from 2 to 3 and shifting the first lookup FDE offset by one bit. On the clean base, make doctor passed and make verify stopped in tools/verify_packets.py with `Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`. Validation here is isolated to this packet.
