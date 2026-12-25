# RE-002 #3929 · RocksDB dictionary finalization on node #115

Vendored crates, zstd-sys, storage consumer. Linux x86-64 ELF virtual addresses before rebasing.
Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference repository revision `acfbcad1c2be4fd8e89034cbe6b57f96a8541a33`.

## Evidence

How does RocksDB pass the sample count alongside a by-value ZDICT_params_t, and where do those fields go next? Existing source links placed the calls. This check reconciles both sides of two stack layouts and identifies two distinct default-level decisions.

In BlockBasedTableBuilder::EnterUnbuffered, a zero dword at RSI+0x868 bypasses the selector. Otherwise 0x60ef7bc tests the byte at +0x880 and 0x60ef7c3 loads the unsigned capacity from +0x864 without changing flags. For nonempty samples, a nonzero selector leads to 0x60ef822 calling ZDICT_trainFromBuffer. Zero jumps to 0x60f0678, loading the level from +0x85c. The compare and conditional move map 32767 to 3 and preserve other levels. Both paths pass RAX to ZDICT_isError at 0x62ab6c0. Its unsigned comparison accepts values strictly above 2^64 − 120 as errors.

At 0x60f071b the six SysV integer registers carry destination, capacity, sample pointer, unsigned minimum of sample bytes and capacity, the same sample pointer again, and lengths pointer. The caller reserves 24 bytes, copies a qword and a dword there, then pushes (lengths end − begin) >> 3. Stack offsets below are relative to RSP immediately before CALL.

| Field | Caller offset | Finalizer read | Interpretation |
|---|---:|---|---|
| nbSamples | 0 | 0x62aba3c, +0x1a0 | Low 32 bits into R9D |
| compressionLevel | 8 | 0x62ab6e9, +0x188 | R12D, zero becomes 3 at 0x62ab723 |
| notificationLevel | 12 | 0x62ab727, +0x18c | Zero, spilled at +0x28 |
| dictID | 16 | 0x62ab6f6, +0x190 | Zero, requesting automatic ID |

The return address, six saved registers and 0x148 local bytes account for 0x180. The count read includes another 0x20 for alignment and three outgoing pushes. At 0x62aba4e the finalizer passes the count to ZDICT_analyzeEntropy in R9D, copied to R14D at 0x62aa73d. Content pointer, length and notification occupy offsets 0, 8 and 16. The receiving frame adds 0x3300 including three page allocations. Its reads at +0x3300, +0x3308 and +0x3310 agree. The notification reload from +0x30 follows an eight-byte stack adjustment.

## Attribution and limits

Field names assume the SysV AMD64 ABI, valid vector bounds and the source correspondence in `src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb` (table/block_based/block_based_table_builder.cc, util/compression.h and include/rocksdb/advanced_options.h). The licensed independent reference `src/node115-db/vendor/zstd-sys-2.2.0+zstd.1.6.0/Cargo.toml` and its zstd/lib/{zdict.h,zstd.h,dictBuilder/zdict.c} support the signature and defaults. These offsets are relative to the tested RSI base. No full object layout is inferred.

The verifier reuses linked compiler output and records from sibling RE-002-node115-{rocksdb-snappy-source-link,zstd-source-link,zstd-tail-link,zstd-text-tail} packets. Their Zstandard comparison used 2.0.13+zstd.1.5.6. It checks blob hashes, PC-relative signed dword FDE starts and ranges, both per-body hashes and raw equality against the authenticated ELF. All 11,233 bytes in five existing bodies agree without masks. No new build or added coverage. A one-bit change to the decoded count displacement from 0x1a0 to 0x1a8 makes it alias the level and fails the independent slot comparison even without a digest check.

The native ABI cannot uniquely identify a Rust wrapper, version or feature set. Establishing target Cargo ownership still requires independent build metadata or a wrapper-specific caller. Runtime options, execution paths and whole-node equivalence remain open.

## Offline replay

Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64 Intel syntax with operand details. Initial focused disassembly used GNU objdump 2.47.20260726. From the repository root with prior packets present, run

```sh
p=research/work-items/RE-002-node115-local23-zstd-sys-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
