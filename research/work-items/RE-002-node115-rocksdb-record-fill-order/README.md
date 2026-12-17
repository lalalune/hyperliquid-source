# RE-002 · RocksDB record field reads

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [RocksDB 8.1.1 source link](../RE-002-node115-rocksdb-snappy-source-link/)
identifies VersionSet::ProcessManifestWrites at 0x5f95b80 and its call
at 0x5f95d03 to VersionSet::LogAndApplyCFHelper at 0x5f6eb50.
Its only call at 0x5f6eb88 reaches ColumnFamilySet::GetMaxColumnFamily,
identified by the [remaining text](../RE-002-node115-rocksdb-snappy-text-tail/)
at 0x5d8d0c0. The [original evidence](../RE-001-record-fill-115/)
remains unchanged.

| Native load | Operand | Width |
| --- | --- | --- |
| 0x5f6eb54 | Next file at src +0xd8 | 64 |
| 0x5f6eb63 | Last sequence through rdx | 64 |
| 0x5f6eb66 | Column-family drop flag at dst +0x134 | 8 |
| 0x5f6eb81 | Column-family set at src +0x40 on the taken arm | 64 |
| 0x5d8d0c4 | Maximum family ID at set +0x70 | 32 |

The [model](../../../tools/record_fill_115.py) reads each operand once.
A Python mapping can perform a value read even for membership checks.
Reading it again can return a different value or reject a valid first
read. The [test](../../../tests/test_record_fill_115.py) changes the
source after the first read and traces both branches.

The model accepts a scalar sequence and an oracle for the maximum.
It checks missing fields and invalid types before updating the edit.
The native code interleaves stores with loads. Only load order, store
order, state at the call and final values on these branches are covered.
There is no atomicity or concurrent mutation claim.

## Offline replay

```sh
p=research/work-items/RE-002-node115-rocksdb-record-fill-order
python3 -B "$p/verify.py"
python3 -B tests/test_record_fill_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [recorded replay](offline.log) checks the three FDE extents,
linked bytes, named call relocations, shifted starts and wrong
destinations. The new test fails on 99a7c10da. All ten checks pass
after correction. No target executable ran. No new byte coverage.
