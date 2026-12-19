# RE-001 #3906 · Owned key promotion at 0x3889fa0

Foundation allocation, rust-alloc. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8601f56194. The [insertion comparison](../RE-001-node115-l1map-owned-row-inserts/)
matched this helper from its parent. Can the collector be reproduced
independently of insertion, and how much of key type and order can
its body and its callees distinguish?

## Observations

All addresses are ELF VAs, exclusive end. In 0x3cdfee0..0x3ce0675
the call at 0x3ce00c9 precedes a nonzero test on RAX. Length at +24
must exceed 63 to reach the promotion at 0x3ce0118. The caller copies
32 bytes to rsp+32 and replaces them with (0,8,0,0). RSI addresses
the copy. The callee at 0x3889fa0..0x388a12f has FDE 0x1217438
and a 28-byte exception table at 0x2cca7c.

The first call at 0x3889fcc makes the temporary vector. Length zero
skips tree allocation and length one skips sorting. For lengths
2 through 20 the call at 0x388a0ec goes to 0x43738a0. Larger lengths
go through 0x64e9338 to 0x36f8100. The empty leaf allocation is 632
bytes, its count is cleared at +626, and the iterator end advances
56 bytes per row. The bulk call at 0x388a088 reaches 0x3555ce0.
The landing pad calls 0x38ed1f0 before resuming unwind.

## Inference and limits

[lib.rs](lib.rs) takes addresses of both collectors over a consuming
deque iterator. The value is the insertion packet's representative
32-byte layout. The standalone probe has no L1Map implementation.
Two fresh builds of each of three key models give these results.

| Key | Collector | Bulk push | Insertion sort |
|---|---:|---:|---:|
| String | 366/399 raw | 2440/2564 raw | 339/347 raw |
| Vec of u8 | 366/399 raw | 2440/2564 raw | 339/347 raw |
| Reverse of String | same body | same body | 25 differences outside fields |

With either ascending key the root equals all 363 bytes outside nine
disjoint four-byte PLT32/GOTPCREL fields with addend -4. Eleven of
twelve visited helpers (9,828 target bytes) also compare equal outside
their own fields. Both models give the same unlinked bytes at every
visited symbol. The reverse model keeps the same 399 and 2,564 bytes
but changes the 347-byte sort reached through the root's own PLT32
reference. Both memcmp fields have unchanged offsets. This supports
ascending lexicographic byte order. UTF-8 validity, concrete private
types and source-level names remain unknown.

0x3dcda40 retains a negative comparison of 752 versus 1,164 bytes.
The second span copy in #115 has a four-row unrolled loop. Next test
which compilation context reproduces both span loops. Other allocator,
panic and import bodies, full data and vtable closure, linked placement,
whole ELF and behavioral identity remain open. Only the collector is
registered once. No helper, alternative, first-party or gate credit.

## Reproduce

Run from the repository root on Linux x86-64 with fresh ignored
directories. [build.sh](build.sh) uses rustc 1.95.0, 16 codegen units,
checked overflow, a ThinLTO driver and the existing compile-only
allocator shim. The linker is true. No Rust program or captured code
runs. [offline.log](offline.log) includes versions and raw output.
[census.py](census.py) reuses the insertion packet's traversal and
unwind checks. [census.json](census.json) records operands, raw target,
both key symbol sets, control, FDEs and exception data. [bodies.bin](bodies.bin)
is the complete unlinked root STT_FUNC. Verification checks the caller
from its FDE start, actual displacements, GOT addends, import names,
CIE and CFI allowing placed pointers and trailing alignment nops,
and LSDA bytes. It rejects short and long extents, shifted starts,
single-bit flips at every byte and redirecting the sort slot to code.

```sh
p=research/work-items/RE-001-owned-promote-3889fa0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" owned-a
bash "$p/build.sh" owned-b
python3 -B "$p/census.py" work/owned-a work/owned-b
for pair in '3cdfee0 3ce0675' '3889fa0 388a12f' '43738a0 43739fb' '3dcda40 3dcdecc'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append `--write` to the census command to refresh retained comparisons.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.
