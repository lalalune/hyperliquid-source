# RE-002 · Zstandard cache argument widths in RocksDB

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This corrects two boundary cases in the Python observations after #8453.
The [static check](check.py) compares both complete FDEs with the
[existing RocksDB source link](../RE-002-node115-rocksdb-snappy-source-link/README.md)
and checks 29 disassembled instructions. No node execution or new body credit.

## Signed shard count

At 0x61c1f42 the cache constructor calls
`std::thread::hardware_concurrency`. It compares EAX with 8 using
signed JLE. The small branch at 0x61c2048 supplies shift 3, count 8
and allocation size 520. Thus 0x80000000 and 0xffffffff both take
this branch. High bits above EAX cannot affect it.

For larger values the loop at 0x61c1f60 shifts the dword 1 by CL and
compares ESI with EAX using signed JL. The shift repeats after 32
values of CL. The largest positive power reachable is 2^30. For
2^30 < EAX <= 2^31 - 1 the loop has no exit. The Python model raises
ValueError to report that case. This is a modeling convention. The
machine code does not throw there. Only terminating shifts reach the
64-bit allocation calculation, so none can activate the later
count >> 57 guard. The probe checks all 32 distinct shift counts
before reporting a cycle.

## Compression holder

In the factory at 0x61c1c10, argument three passes from EDX to R13D
and into the dword at +0x40. Argument four passes from RCX to R12
and into the qword at +0x48. The check varies these arguments
independently, keeping the six-qword template and low kind byte fixed.

## Offline checks

The [merged models](merged.log) at
`f9db143b07ef03e1d86c9aaf368c3b1581ac3f3e` fail 10 of 98 shard
probes and 21 of 49 holder probes. The [correction](corrected.log)
passes all 147 probes and [both existing suites](tests.log) with the
revised boundaries. Python 3.14.10 and GNU objdump 2.47 were used.

```sh
p=research/work-items/RE-002-node115-zstd-cache-widths
python3 -B "$p/check.py"
python3 -B tests/test_zstd_compress_cache_115.py
python3 -B tests/test_zstd_decompress_cache_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the negative control, add `--models "$old"` to the checker, where
`$old/tools` contains both original Python modules from the merge above.
The expected exit code is 1. The supplied logs record model and FDE
hashes, all differing observations and aggregate counts.
