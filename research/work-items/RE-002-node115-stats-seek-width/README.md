# RE-002 · Persistent stats seek conversion

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This corrects the Python observation of the seek buffer in
`rocksdb::PersistentStatsHistoryIterator::AdvanceIteratorByTime`.
The [checker](check.py) compares all 2,511 bytes at 0x606ef50 to the
[prior source link](../RE-002-node115-rocksdb-snappy-source-link/README.md),
then checks the instruction sequence and format. No target execution
or new body credit.

## Which bytes reach Seek

The unsigned qword comparison at 0x606efed selects the larger of
the caller's bound and the node field at +8. At 0x606efd9 the R8
address resolves to 0x444749. The six bytes there are
`25 30 31 30 64 00`, or `%010d` and its terminator. The signed
decimal conversion uses the low dword after qword selection.

The `__snprintf_chk` call receives both size limits as 11 and a
destination at RSP+0x1ad. The explicit zero at RSP+0x1b7 is ten
bytes later. For a signed dword the full conversion requires ten
or eleven characters. The latter loses the final character.
The call to strlen at 0x606f015 supplies the length at RSP+0x88,
paired with the buffer pointer at RSP+0x80. The virtual call at
0x606f035 receives a ten-byte view. Its length excludes the NUL.
No downstream virtual implementation is assumed.

## Offline checks

Python 3.14.10, GNU objdump 2.47 and local glibc 2.44 were used.
The libc probe checks the actual format against 17 pairs of bounds
with an extra sentinel outside the 11-byte destination. Two pairs
require truncation. The [merged observation](merged.log) at
`84b885acc379da9e85960cbba922279e162e049c` differed on 12 pairs.
The [revised observation](followup.log) matches all 17 and the
[updated suite](tests.log) passes 120 checks. This use of host libc
does not establish the identity of the original runtime library.

```sh
p=research/work-items/RE-002-node115-stats-seek-width
python3 -B "$p/check.py"
python3 -B tests/test_stats_snapshot_insert_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the negative control, add `--models "$old"` to the checker with
the merged Python module under `$old/tools`. Expected exit status 1.
