# RE-009 · Stored archive row decoding and diagnostics

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Decoder and caller behavior

The [point and scan paths](../RE-009-node115-archive-admission/README.md)
call 0x26985d0 at 0x2698fc4 and 0x2698337 respectively. The decoder
calls 0x1968f20 with the borrowed input. After a failure, 0x269864f
passes the original pointer and length to 0x26e2a80. The format template
at 0x4304a5 contains two placeholders separated by a colon and a space.
Its arguments are the MessagePack error and the encoded string, in that
order. The result uses error tag 4. The success path moves the checked row.
The first word, other error variants and the type names are only modeled
where observed. No stable Rust ABI across toolchains is assumed.

The [Rust reader](../../../src/node115-db/archive-block/reader.rs)
now routes pinned points and cursor values through the
[stored decoder](../../../src/node115-db/archive-block/stored.rs).
The encoded text can contain the whole stored record, including unread
bytes. The point caller maps failure to absence, and the scan skips the
entry. Neither publishes that diagnostic. The separate range-length check
and outer RPC errors remain caller responsibilities.

The encoder uses the standard alphabet with padding. Its 323 bytes of
configuration and lookup data at 0x5f405b agree with base64 0.20.0, the
engine call through 0x64e1938 reaches [0x1607710](../RE-002-node115-base64-engine-choice/README.md),
and the panic locations end in `base64-0.20.0/src/encode.rs` at 168:45,
216:9 and 55:28. Build-root strings differ. Only the path suffix and
line and column are compared for those pointers.

## Complete FDE comparisons

| Start | Reconstructed function | Build | Raw equal / bytes | Four-byte fields |
| --- | --- | --- | ---: | ---: |
| 0x26985d0 | Stored row decoder | archive-errors | 342 / 398 | 15 |
| 0x26e2a80 | base64 encode | archive-admission | 370 / 430 | 15 |
| 0x5c3ee30 | rmp-serde error display | archive-errors | 377 / 454 | 21 |
| 0x262da70 | String display | archive-errors | 16 / 20 | 1 |
| 0x26ae850 | rmp-serde error drop glue | archive-errors | 44 / 56 | 3 |

Only the first row counts as first-party. [Records](records.json) bind
the [raw rebuild](rebuilt.hex) to live FUNC symbols, unmodified target
bytes, disassembly extents, RELA entries and destinations. Only PC32,
PLT32 and GOTPCREL operands with addend -4 are masked. The verifier
compares 23 jump destinations to local instruction boundaries, checks
literals, GOT and PLT bindings, and the UTF-8 error vtable layout and
slots. Callback and allocator interiors remain separate. No credit for
0x1968f20, the full caller chain, linked data, ELF or snapshot parity.

ThinLTO produces a 401-byte decoder in the native build and a 12-byte
encoder forwarding stub in the isolated build. Both are preserved as
excluded results. The isolated binary compiles the same stored.rs using
the public checked reader. No single linked-image match is implied.
[Prior comparisons](prior.json) preserve the old source bytes and
measurements for all changed bodies in admission and pin verification,
keyed by unchanged target starts and hashes. The wire conversion, typed
point and scan still differ at 467/605, 257/394 and 1,405/1,484 bytes.

The isolated encoder depends on codegen-unit partitioning, not on the
checkout path. With Cargo's default 16 units the probe inlines the engine
into a 430-byte body that is byte-identical, relocation fields included,
to the native encoder compared above. Nine checkout paths and the 224d1a3020
sources all gave that body. 32, 64 and 256 units give the recorded 12-byte
stub but move the decoder's Display callback into another object, so they
do not reproduce the decoder records. verify_stored.py accepts either form
and keeps the recorded stub in records.json. It compares records.json with
legacy symbol hashes, `.llvm.<N>` suffixes and `anon.<hash>.<N>` labels
normalized, because Cargo derives them from the absolute path of the path
dependencies. Every other byte, and rebuilt.hex, must match exactly.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, Linux x86-64 ThinLTO with overflow checks,
jemalloc, GCC 13 for the C object and Capstone 5.0.7. From the repository
root with the locked dependencies and static archives cached, run

```sh
export PIN_CXX="$PWD/work/ubuntu-gcc13/bin/g++"
export ROCKSDB_LIB_DIR=$(realpath work/target/pr-merger-1-w2-rdb/release/build/librocksdb-sys-*/out)
export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" BZIP2_SYS_STATIC=0 TMPDIR=/dev/shm
p=research/work-items/RE-009-node115-stored-archive-errors
bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both builds passed six error controls, including empty
input, invalid markers, a short row and unread suffixes. The verifier
rejected all 1,358 individual byte mutations including the 220 operand
bytes. Both runs also passed the native missing, malformed, retained pin,
reopen and scan controls using temporary synthetic databases.

Runtime logs: [Offline controls and comparisons](validation.txt).
The node ELF was only read statically.
