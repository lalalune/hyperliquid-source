# RE-001 · When does the WalManager destructor stop?

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follow-up to #8814, #8820 and the [original trace](../RE-001-object-destructor-5b3a0-115/README.md).
The base for the regression check is `17f5561baaf98417d913e04e914b5a9f87a8314f`.

## Evidence

The [replay](verify.py) compares five complete .text FDEs to their
[GCC 13 source builds](../RE-002-node115-rocksdb-snappy-source-link/).
All 7,643 bytes match without masking. The [log](branches.log) includes
the FDEs, SHA-256 values, source symbols and relevant instruction bytes.
All five intervals already have credit. No new coverage or gate change.

* At 0x5d84898 the cold DBImpl constructor path passes RBX + 0x1518
  to WalManager::~WalManager at 0x5d5b3a0. The earlier census found
  one direct caller. DBImpl::~DBImpl also contains two inlined sequences,
  0x5d87ae7..0x5d87bde and 0x5d88278..0x5d88376, ends exclusive.
  Each has the same ten external transfers in instruction order as
  the standalone path. The last sized delete is a call in both copies
  and a tail jump in the standalone body.
* The branch at 0x5d5b3b7 bypasses only the +0x160 shared release.
  Both paths pass the address at +0x110 to 0x60d5170. Both inlined
  copies use +0x1628. A false input marker previously suppressed the
  call. The model still validates this legacy boolean for existing
  records. Neither value can bypass destruction of the embedded mutex.
* At 0x60d5189 the wrapper calls pthread_mutex_destroy. Testing EAX
  with 0xffffffef permits zero or 16. A separate equality test permits
  110. All other results reach the diagnostic, temporary string disposal
  and abort at 0x60d51ed. The model accepts a supplied integer, uses
  its low dword and summarizes the failure path as one terminal event.
  It assumes an intact stack canary and returning diagnostic helpers.
  No claims about which results a native process actually encounters.
* The property map clear loads the bucket count at 0x5d5b36c and uses
  it for memset. The outer routine reloads the count at 0x5d5b492
  before testing for inline storage. The inline branch skips the final
  delete. The earlier model admitted a malformed count on this path.
  The model now checks the count for inline buckets too. Shape checks
  apply to complete synthetic inputs before producing a trace.

## Source interpretation

The [compile-only checks](layout.cc) use the pinned librocksdb-sys
0.11.0+8.1.1 archive and local GCC 16 libstdc++ internals. They bind
the observed offsets to these release fields. The matched machine
code comes from the separate GCC 13 replay. The assertion-enabled
control changes the DBImpl offset from 5400 to 5664, the manager size
from 360 to 368 and the outer tracer control block from 352 to 360.
The earlier source licenses apply. New checks are MIT.

| Relative offset | Interpretation |
| --- | --- |
| +0x160 | IO tracer shared control block |
| +0x110 | Cache mutex |
| +0xd8 | First-record cache, 24-byte nodes and inline bucket at +0x108 |
| +0xd0, +0xc0, +0xb0 | FileSystemPtr control blocks for wrapper, tracer and filesystem |
| +0x58 | FileOptions IO property map, 80-byte nodes and inline bucket at +0x88 |

[Offline results](offline.log) include the previous failures and the
debug layout control. The intervening #8820 already
fixed the unconditional call and its empty-case verifier. This packet
retains those changes. The original
binary excerpts, census, records and direct-call scan remain intact.
The trace does not reconstruct the diagnostic text conversion, exception
cleanup, shared pointee behavior or all storage owner lifetimes.

## Offline replay

Run from the repository root with the cached crate and Python 3.14.
Only the assertions, static decoders and synthetic models run.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools LC_ALL=C
p=research/work-items/RE-001-node115-wal-manager-teardown
old=research/work-items/RE-001-object-destructor-5b3a0-115
widths=research/work-items/RE-001-node115-teardown-widths
(cd "$p" && sha256sum -c MANIFEST.sha256)
(cd research/work-items/RE-002-node115-rocksdb-snappy-source-link && sha256sum -c MANIFEST.sha256)
bash "$p/layout.sh" ~/.cargo/registry/cache/index*/librocksdb-sys-0.11.0+8.1.1.crate
python3 -B "$p/verify.py" | cmp - "$p/branches.log"
python3 -B "$old/verify.py"
python3 -B "$widths/verify.py" | cmp - "$widths/excerpts.log"
mapfile -t tests < <(tail -n +2 "$widths/review.tsv" | cut -f7 | tr ',' '\n' | grep -v '^-$')
python3 -B -m pytest -q --tb=short "${tests[@]}"
before=$(mktemp -d work/old-wal.XXXXXXXX)
mkdir "$before"/{tests,tools}
git show 17f5561baaf98417d913e04e914b5a9f87a8314f:tools/object_destructor_5b3a0_115.py > "$before/tools/object_destructor_5b3a0_115.py"
cp tests/test_object_destructor_5b3a0_115.py "$before/tests/"
# Repeat with 1342f7741 for the second negative control.
(cd "$before" && python3 -B -m pytest -q --tb=line tests/test_object_destructor_5b3a0_115.py)
```
