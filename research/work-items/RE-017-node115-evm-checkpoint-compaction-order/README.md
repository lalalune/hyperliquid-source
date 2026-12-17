# Bind full-range compaction to both node #115 EVM checkpoint marker paths

HL115-012 / RE-017 checkpoint publication, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

HL115-012 asks which storage operations precede EVM checkpoint completion. The marker-writer packet begins after the database call on both selected paths. It leaves the preceding operation unresolved. This packet identifies that call and its exact return contract. Prior [typed-marker evidence](../RE-017-node115-evm-marker-writer/README.md) identifies the downstream helper; [uppercase marker evidence](../RE-009-node115-checkpoint-marker-uppercase/README.md) resolves the filename.

## What the target establishes

At 0x2ad965e and 0x2cb10ee, both node paths clear RSI, RDX, RCX and R8 and call through slot 0x64e6f68. Its ELF relocation resolves to 0x5d34700, the matched RocksDB rocksdb_compact_range C wrapper. The DB pointer is supplied by the caller, and the two pointer/length pairs describe unbounded lower and upper keys. On the selected normal continuations, the callers construct the typed marker using selector 2, then call its existing file helper. The C interface discards the status returned by the C++ method, so the marker path cannot use this call's return value as a success certificate.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The vendor census identifies the linked RocksDB functions where available. Independently identified callers are labeled in the range listing. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

The post-commit target verifier checks both relocations, the four zero arguments at each site, the default-options virtual call, and forward branches in the two original native intervals. A C API reference fixture independently checks the exact void signature and runs full-range compaction on a local DB containing two flushed versions of a key. Reading the value afterward returns the newer version. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

This establishes call and normal-return ordering on the two selected paths. The reference does not create a node marker. File or directory fsync, successful compaction on the captured node, crash durability and validity of all previously written checkpoint contents remain unresolved.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-017-node115-evm-checkpoint-compaction-order')
sys.path.insert(0, 'tools')
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
data = Path('artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sections, hdr = unwind_index(data)
_, all_fdes = eh_frame_records(data, sections)
indexed = {(r['start'], r['fde']) for r in hdr}
bounds = {(r['start'], r['end']) for r in all_fdes if (r['start'], r['fde']) in indexed}
for row in csv.DictReader((p/'native.tsv').open(), delimiter='\t'):
    lo, hi = int(row['start'], 16), int(row['end'], 16)
    assert (lo, hi) in bounds and hashlib.sha256(read_va(data, lo, hi-lo)).hexdigest() == row['sha256']
for line in (p/'instructions.txt').read_text().splitlines():
    va, raw, _ = line.split('\t', 2)
    expected = bytes.fromhex(raw)
    assert read_va(data, int(va[:-1],16),len(expected)) == expected
print('3 ELF function ranges and 52 instruction windows matched')
PYVERIFY
python3 -B research/work-items/RE-017-node115-evm-checkpoint-compaction-order/verify_order.py
```

Set `ROCKS` to the absolute path of the unpacked archive's `rocksdb` directory. Compile the clean public reference source on a Unix host, then run the following inside this evidence directory. The library build produces make_config.mk with the flags for its host.

```sh
(cd "$ROCKS" && ROCKSDB_DISABLE_JEMALLOC=1 ROCKSDB_DISABLE_SNAPPY=1 ROCKSDB_DISABLE_TBB=1 ROCKSDB_DISABLE_LZ4=1 ROCKSDB_DISABLE_ZSTD=1 DEBUG_LEVEL=0 PORTABLE=1 DISABLE_WARNING_AS_ERROR=1 make -j4 static_lib)
make -f - ROCKS="$ROCKS" OUT="$(mktemp -d)/reference" replay <<'MAKE'
p := $(abspath .)
include $(ROCKS)/make_config.mk
ifeq ($(shell uname -s),Darwin)
probe_ldflags := -Wl,-dead_strip
probe_cxxflags := -mmacosx-version-min=11.0
endif
replay:
	$(CXX) -std=c++17 -DNDEBUG -fno-rtti $(PLATFORM_CXXFLAGS) $(probe_cxxflags) -I$(ROCKS) -I$(ROCKS)/include $(p)/reference.cc $(ROCKS)/librocksdb.a $(probe_ldflags) $(PLATFORM_LDFLAGS) $(probe_cxxflags) -o $(OUT)
	$(OUT) | diff - $(p)/expected.txt
MAKE
```
