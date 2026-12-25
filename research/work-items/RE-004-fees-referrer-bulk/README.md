# RE-004 #3913 B-tree bulk construction for referrer rows

Fees lane, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2911f2cf6a. Static reconstruction of five Rust allocation
library functions called from the referrer map. No first-party byte
credit or gate change. The full component denominator remains unknown.

## Evidence

The [fees inventory](../RE-004-node115-fees-owner-inventory/) identifies
the five starts as fees-exclusive. Direct calls link the referral code
operation at 0x3c193d0 through entry 0x3ccb770 and collection 0x387feb0
to 0x3576110. A second path from 0x3cbbd10 through 0x38854b0 joins it.
The census checks both chains, all indexed incoming direct call sites for
the five selected functions, ELF virtual extents from .eh_frame and
complete post-ThinLTO STT_FUNC bodies.

| ELF VA interval | Inferred operation | Profile | Raw equal | Placed | Fields |
|---|---|---|---:|---:|---:|
| [0x3576110,0x3576bdb) | NodeRef bulk_push | bulk | 2626 | 2763 | 35 |
| [0x364e8b0,0x364ec0b) | DedupSortedIter next | bulk | 848 | 859 | 3 |
| [0x34a7a00,0x34a7b00) | DedupSortedIter drop glue | bulk | 232 | 256 | 7 |
| [0x3d82030,0x3d821e1) | Vec drop glue | bulk | 402 | 433 | 8 |
| [0x3d62850,0x3d62a10) | Vec IntoIter drop | cleanup | 416 | 448 | 8 |

The bulk loader calls the iterator at 0x35762ed. It consumes sorted
104-byte rows. The iterator compares 20-byte keys and disposes of
superseded values while retaining the last entry of a run. Tests use
zero, one, leaf-capacity and larger inputs, including repeated keys with
different heap allocations and nested maps, a rotated deque and partially
consumed vectors. The compiled comparisons support this interpretation
inside the allocation library. They do not establish that an outer
deserializer accepts duplicate rows or that all layouts are unique.

## Implementation and comparison

[load.rs](load.rs) adds two consuming conversions to the typed model
from [the schedule cleanup](../RE-004-fees-schedule-drop/). The wrapper
functions retain generic instantiations. The model uses String, a nested
map with 20-byte keys and chrono timestamps, and three integer fields.
The exact field names and types are inferred. The existing locked
trading-state harness supplies chrono and tikv-jemallocator. The build
records toolchain and input hashes. Both runs of each profile agree on
the selected bytes, symbols and fields.

The bulk profile uses 16 codegen units and import limit 40. The cleanup
profile uses 8 and 100. They resolve different inlining choices. In bulk,
the IntoIter destructor and the nested dying_next at 0x3905a40 give
432/448 and 671/938 bytes respectively. Cleanup places both, but grows
the deduplicator to 1681/859. The unequal candidates and differing
prefix counts outside source fields are retained as negative controls.
No single link reproducing all five functions is claimed.

[census.json](census.json) retains original target bytes, object bytes,
field metadata, CFI and available LSDA for the selected windows.
[bodies.bin](bodies.bin) concatenates only the unlinked selected bodies.
Each of the 61 fields is a compiler-emitted four-byte PC32, PLT32 or
GOTPCREL displacement. The replay resolves S + A - P at each field and
requires equality everywhere. The assignments check direct symbol
identity, distinct slots and dynamic relocation contents, named memcpy,
memmove and unwind imports, panic strings and source locations. No
vtable operands were needed. CIE and CFI agree after resolving pointers
and removing four terminal DW_CFA_nop bytes from each of the two
deduplicator object FDEs. The original bytes are preserved. Every new
window has one indexed match outside relocation fields. Adjacent starts,
38,072 one-bit changes and 61 displaced bindings fail.

The 187-byte drops at 0x3d950f0 and 0x3d5b5c0 use distinct copies of the
same row destructor, also seen at 0x4535f30. Neither receives credit.
The supporting placements at 0x34ac670 and 0x3905a40 are already covered.
No supporting unwind, full allocator, transitive panic path or whole-ELF
claim. Next determine which import context keeps the 859-byte next and
448-byte destructor together.

## Reproduce

Run in the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Only independently compiled tests run.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-referrer-bulk
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate using `python3 -B "$p/census.py" --write`.
Apply the census registrar with `python3 -B "$p/register.py"` and
regenerate using `make catalogue` after staging the packet.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-9): build_delta in census.py now tags a window rust-core when its recorded symbol is core::ptr::drop_in_place glue (registry rule, RE-002-node115-alloc-owner-corrections-4), otherwise as before; the registry shard was retagged to match. census.json and bodies.bin are unchanged; census.py main was not rerun.
