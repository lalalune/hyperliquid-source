# RE-002 · RocksDB integer option dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The column family and DB option map models shared a signedness error.
The serializer table at 0x978650 sends types 1 and 2 to 0x60ba678,
which calls the signed dword routine at 0x5f06bb0. Type 3 goes to
0x60ba8a8, where the sign comes from bit 63. Both database tables lack
types 2 and 3. The column family option
`ImmutableCFOptions.max_write_buffer_size_to_maintain` has type 3.
On the previous model, serializing -1 produced 18446744073709551615.
It now produces -1. The generic DB cases use a synthetic lookup.

The parser table is at 0x9786b4. The signed dword conversion checks
the range before shifting. The unsigned dword conversion at 0x61d1840
checks the high half after scaling. The qword conversion routines check
range errors before scaling. The tables at 0x97e998 and 0x97ea50
select 10, 20, 30 or 40 bits from the first suffix character, in either
case. The signed dword helper accepts the first three scales. The
column family model preserves the difference between stored low bits
and out-of-range decimal input. This work leaves the DB parser's existing
base selection and unsupported option kinds open.

The [replay](check.py) reads the authenticated ELF and checks the two
dispatch tables, both suffix tables and the relevant instructions.
Its storage oracle reads integer bytes at the target widths. Run from
the repository root with GNU objdump and Python 3.14.

```sh
p=research/work-items/RE-002-node115-rocksdb-option-integers
LC_ALL=C python3 -B "$p/check.py" | diff - "$p/offline.log"
python3 -B -m pytest -q tests/test_{cfoptions_maps,optiontypeinfo_maps}_115.py
```

[Offline output](offline.log) covers 1,346 column family and 1,165 DB
and generic controls. The tests include the signed -1 regression, invalid
values, wrap and overflow cases, ignored entries and suffix boundaries.
These are static model checks with no new exact function credit.
