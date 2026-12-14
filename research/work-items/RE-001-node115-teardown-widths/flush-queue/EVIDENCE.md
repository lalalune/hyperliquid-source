# RE-001 · Which queue is destroyed at 0x5d5a350?

Foundation utilities #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review of #8790 at 20ad2ed9636118d46ffe213e7ac671e5b906360f, included in
c5974944ee97ed0d32500e312f217eda1134cc13. This extends the
[original teardown analysis](../../RE-001-composite-teardown-5a350-115/)
and the [width review](../README.md).

## Identification and field evidence

The [static replay](verify.py) compares six complete .text FDEs against
the [RocksDB source link](../../RE-002-node115-rocksdb-snappy-source-link/)
with no masks. All 10,753 bytes match. These are existing registry matches.
The [log](branches.log) records the hashes, addresses and branch bytes.
The public librocksdb-sys 0.11.0+8.1.1 crate with SHA-256
`d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`
supplies the source names. Its db/db_impl/db_impl.h lines 2045–2054 and
2524 identify the request and queue. The source link supplies independent
compiled sections for the consuming functions.

* DBImpl construction cleanup at 0x5d84a13 and destruction at 0x5d87d02
  and 0x5d8844a each pass RBX + 0x1278 to the deque destructor. The
  scheduling slow path at 0x5ddb154 computes the same pointer before its
  tail jump to the FlushRequest push helper at 0x5dda9b0. The fast path
  uses +0x12a8 and +0x12b8, the deque's finish cursor and limit at +0x30
  and +0x40. The cursor advances 0x40 bytes at 0x5ddaf6e.
* GenerateFlushRequest stores the reason dword at +0 at 0x5de0b60 and
  forms the map address at +8. SchedulePendingFlush copies this dword
  at 0x5ddaeab and 0x5ddaecf. The destructor skips it. The request holds
  a column-family pointer to maximum memtable ID map. The scheduler
  checks element count +0x20, uses the head at +0x18, selects +0x38
  for one bucket and copies 16 payload bytes into each 24-byte node.
  These observations give roles to the earlier anonymous record,
  node list and bucket array. Full scheduling semantics remain outside
  this teardown model.

## Independent loop bounds

0x5d5a380 increments the begin slot by eight before the unsigned JAE
at 0x5d5a39a. The JB at 0x5d5a42f repeats the middle walk. Only then
does JE at 0x5d5a43f choose between combined and split record ranges.
The native prologue loads both iterators even when some fields will
not affect the selected path. Each record loop stops on equality.

The final block deletes instead increment the end slot by eight
at 0x5d5a565 and compare the original begin slot using JAE at
0x5d5a571 and JB at 0x5d5a587. A skipped block loop with a non-null
map still reaches the tail delete. The two additions each wrap as
qwords and the subsequent unsigned comparisons are independent.

The [offline tests](offline.log) include reversed or wrapped slot
bounds, a bit-63 crossing, the record equality loop and missing backing.
These synthetic controls isolate the instructions. They make no claim
that malformed states can occur in normal operation or are safe native
inputs. Refusing incomplete steps and missing backing is a Python
model policy. No gate or byte credit changes.

## Replay from the repository root

Use Linux x86-64, Python 3.14.10, pytest, Capstone 5.0.7, GNU binutils
and the local crate cache. The original verifier expects
work/hl-node-115.bin as a local alias of artifacts/node/115/hl-node.
Only the independently written model executes.

```bash
export PYTHONPATH=.:tools PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-001-node115-teardown-widths
r="$p/flush-queue"
t=tests/test_composite_teardown_5a350_115.py
(cd "$r" && sha256sum -c MANIFEST.sha256)
python3 -B "$r/verify.py" ~/.cargo/registry/cache/*/librocksdb-sys-0.11.0+8.1.1.crate | diff -u "$r/branches.log" -
python3 -B research/work-items/RE-001-composite-teardown-5a350-115/verify.py
python3 -B "$p/verify.py"
python3 -B -m pytest -q --tb=short "$t" $(cat research/work-items/RE-001-cfoptions-maps-115/branch-review/tests.txt)
tmp=$(mktemp -d)
mkdir "$tmp"/{tests,tools}
cp "$t" "$tmp/tests/"
m=tools/composite_teardown_5a350_115.py
git show c5974944ee97ed0d32500e312f217eda1134cc13:"$m" > "$tmp/$m"
(cd "$tmp" && python3 -B -m pytest -q --tb=short "$t")
```

The final command is a negative control. It must fail four tests.
