# RE-002 · Completing the RocksDB and Snappy text interval in node #115

The replay reconstructs **5,116,742 consecutive bytes** at [0x5d2ca00, 0x620dd46) of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It accounts for 5,053,719 bytes in 10,221 complete .text FDEs plus 63,023 bytes of LLD alignment gaps. Every byte compares equal with no masks. The whole interval's SHA-256 is `5b2001319a2030036e8273aee16217257190a89fb62e06ba37b9b5f756f6fece`.

The [new source-linked bytes](linked-code.bin) and [per-FDE records](linked-comparison.json) cover the following two sets, disjoint from the 7,226 rows in the [first source link](../RE-002-node115-rocksdb-snappy-source-link/README.md).

| Foundation dependency scope | FDEs | Equal unlinked positions | Raw matched bytes |
| --- | ---: | ---: | ---: |
| [Existing wave 3 TLS rows](../RE-002-node115-native-libs-wave3-tls-census/README.md) | 308 | 547,058 | 599,910 |
| Remaining gaps in the registered interval | 2,687 | 56,369 | 68,021 |
| Combined supplement | 2,995 | 603,427 | 667,931 |

At baseline `1be086991fa0c2cfed7c72961074473ba3140f56`, a registry intersection check found only the 6,406 vendor, 820 wave 2 and 308 wave 3 rows, each a complete FDE. Wave 3 retains its original IDs, source hashes and target hashes. The 2,687 additional IDs use the node115-rocksdb-link prefix and hexadecimal start VA. The additional rows include 16 Snappy functions totaling 253 bytes.

## Placement and controls

The previously pinned compiler archives and 50 public C roots reproduce the complete input section order and lengths. The verifier independently regenerates the first source link, inserts all FDEs from source into the probe's text and retains LLD's own alignment bytes. Removing the write-batch destroy root changes the section count. Exact byte equivalence establishes this layout for this interval. It does not uniquely identify every source name. Among the 2,995 additions, 727 rows share a linked hash with another row and there are 2,350 distinct hashes. The records preserve the particular source unit, section index and name used for each placement.

* A 2,632-byte [jemalloc thread-local initializer](tsd-template.bin) from a GCC 13.3 build of the [locked profiling probe](../RE-002-node115-native-libs-wave2-census/jemalloc061-stats-prof/Cargo.lock) occurs exactly once, ending at the end of the node's .tdata section. The preceding eight-byte alignment interval contains one possible address for RocksDB's initialized perf_level byte at offset 0xd0. Against PT_TLS memory size 0x1180 this gives thread-pointer offset −4272. The same initializer was observed with multiple jemalloc wrapper builds.
* The reconstruction hypothesizes that the 11 zero-initialized RocksDB TLS sections terminate .tbss. Using the compiler's input order, sizes and alignments, two possible starts reach the PT_TLS endpoint. The latest aligned one gives offset −1032. The alternative at −1040 leaves 881 differing bytes across 268 complete functions. The report retains its hash and the per-body mismatching byte positions. No target instruction displacement is used to derive the layout.
* The source linker inputs contain 1,480 TLSGD pairs. The 1,346 local bindings relax to a thread-pointer load and LEA with the derived TLS offset. The other 134 use the two R_X86_64_TPOFF64 slots for the C++ once-call variables and relax to a load and RIP-relative ADD. Three TLSLD pairs relax to thread-pointer loads. Eight DTPOFF32 fields take their corresponding local thread offsets. The paired __tls_get_addr calls are consumed as part of those transformations. Ordinary fixups follow the first source link. The __popcountdi2 helper from the pinned Rust 1.95.0 compiler-builtins archive has one exact placement in .text at 0x63f0960. It is an external witness only.
* Each source-field tuple contains the object relocation offset, ELF kind, symbol or section, destination and addend. For TLSGD the destination is a derived thread offset or a GOT slot. TLSLD uses zero as the module base after relaxation. The verifier changes one displacement by one byte in each of 1,920 bodies carrying fixups and flips a bit in the first byte of each of the other 1,075 bodies. All 2,995 controls fail the full comparison.

This is static evidence of a complete text interval for a particular dependency build hypothesis. It leaves the rest of the node, non-text dependency data, original tool invocation, exact wrapper versions and runtime behavior outside the claim.

## Replay

Follow the [first packet's offline build instructions](../RE-002-node115-rocksdb-snappy-source-link/README.md#reproduction), retaining its shell variables `w`, `u`, `out` and the toolchain environment. Then run from the repository root.

```sh
p=research/work-items/RE-002-node115-rocksdb-snappy-text-tail
python3 -B "$p/rebuild.py" --rdb-dir "$out"/rdb/release/build/librocksdb-sys-*/out --lz4-dir "$out"/lz/release/build/lz4-sys-*/out --zstd-dir "$out"/zstd/release/build/zstd-sys-*/out
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To verify the auxiliary initializer from licensed source, use the original [jemalloc manifest](../RE-002-node115-native-libs-wave2-census/jemalloc061-stats-prof/Cargo.toml) under the same Ubuntu GCC toolchain.

```sh
cargo +1.95.0 build --offline --locked --release --manifest-path "$w/jemalloc061-stats-prof/Cargo.toml" --target-dir "$out/jem" -j4
"$u/objcopy" -O binary --only-section=.tdata._rjem_je_tsd_tls "$out"/jem/release/build/tikv-jemalloc-sys-*/out/build/src/tsd.pic.o "$out/tsd.bin"
cmp "$out/tsd.bin" "$p/tsd-template.bin"
```

Two offline relinks produced the same output.

```text
2995 additional FDEs, 667931 code bytes, 5116742 contiguous bytes
5b2001319a2030036e8273aee16217257190a89fb62e06ba37b9b5f756f6fece complete text including alignment
598f6bc1e16a325892af700fc9d80e9c4d55becaed6463bea98db6840b61cd2a linked-code.bin
e5512774f5390273db6446ec9878f51a1933de71363f69be712caece5bbfbd83 linked-comparison.json
```

The retained sections carry the applicable [RocksDB](ROCKSDB-LICENSE), [LevelDB](LEVELDB-LICENSE), [Snappy](SNAPPY-LICENSE) and [jemalloc](JEMALLOC-LICENSE) terms. The node and probe executables are read only as data.
