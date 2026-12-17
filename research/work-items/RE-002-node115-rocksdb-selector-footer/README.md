# RE-002 · RocksDB selector footer and flag erratum

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This corrects the footer, selector width and raw return interpretation in
[the earlier selector packet](../RE-001-selector-dispatch-6a820-115/README.md).
The earlier evidence is preserved. No additional coverage is claimed.

The [static replay](check.py) compares all 908 bytes of
`SomeFileOverlapsRange` and 171 bytes of `AppendInternalKey` with
[the licensed RocksDB build](../RE-002-node115-rocksdb-snappy-source-link/README.md).
At 0x5f6a951 the immediate is 0x00ffffffffffffff. Stores at 0x5f6a963
and 0x5f6a974 put that qword and tag 0x16 from 0x9702ab into the record.
At 0x5eaa0a4–0x5eaa0cc, shifting left eight, ORing the tag and appending
eight little-endian bytes yields `16 ff ff ff ff ff ff ff`.

The test at 0x5f6a84f reads SIL. Given one entry and two null endpoints,
0x100 scans and returns 1. A nonzero low byte selects find. At 0x5f6a920
EBX saves ESI. The null start selects index zero at 0x5f6aa30. After the
in-range check, 0x5f6a9c3 copies EBX into EAX and a null end branches
directly to 0x5f6a8fa. The normal epilogue preserves EAX. Thus 0x101 and
0x80000001 return their full low dwords. These are register controls
outside ordinary C++ boolean inputs. The empty case returns zero.

The [#8419 head](head.log) fails the key and three selector cases.
The [corrected replay](corrected.log) passes the exact key and all 3,835
flag cases. Only the Python model runs. The static checks used GNU
objdump 2.47 and Python 3.14.10. From the repository root, reproduce with

```sh
p=research/work-items/RE-002-node115-rocksdb-selector-footer
python3 -B "$p/check.py"
python3 -B tests/test_selector_dispatch_6a820_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the negative replay, pass `--model` with a copy of
`tools/selector_dispatch_6a820_115.py` from commit
`80aa707a281750079312c64493294e2528d9f199`. The expected exit code is 1.
