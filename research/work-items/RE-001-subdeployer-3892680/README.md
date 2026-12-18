# RE-001 #3906 · Nested ring promotions at 0x3892680 and 0x38933f0

Foundation, rust-alloc dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031 and [the ring comparator](../RE-001-ring-rows-3884c80/census.py).
Can a set of users and a nested map reproduce the respective promotion
functions, including their sort and cleanup calls?

## Reproduce

From the repository root with fresh ignored directories. [build.sh](build.sh)
uses the pinned Rust 1.95.0 sysroot and existing jemalloc ABI model. The
optimized Linux x86-64 rlib uses overflow checks, embedded bitcode, v0 names
and eight codegen units for the set or sixteen for the nested map. A
ThinLTO driver retains the entry points with true as linker. No application
or captured binary runs. [offline.log](offline.log) gives versions and hashes.

```sh
p=research/work-items/RE-001-subdeployer-3892680
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" sets-a
bash "$p/build.sh" sets-b
python3 -B "$p/census.py" work/sets-a work/sets-b
for pair in '3cc81c2 3cc8213' '3cd3291 3cd32da' '3892680 3892841' '38933f0 38935d4' '4370b40 4370cf8' '43716a0 437191e' '36e4c50 36e4d7a' '36e49f0 36e4b32' '3565200 3565b30'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append `--write` to regenerate comparison records. Initial registration
uses `python3 -B "$p/register.py"` followed by `make catalogue`.

## Evidence

ELF virtual addresses, ends exclusive. At 0x3cc81c2 and 0x3cd3291 the
callers skip conversion if RAX is zero or the unsigned length at +24
is at most 63. They copy the four words and reset the old ring to
(0,8,0,0). The calls at 0x3cc820e and 0x3cd32d5 take stack offsets
(+96,+16) and (+16,+48) respectively.

| Collector | FDE record | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x3892680..0x3892841 | 0x1218a90 | 394/449 | 389/389 |
| 0x38933f0..0x38935d4 | 0x1218cb0 | 429/484 | 424/424 |

Both have an empty branch with vector drop, skip sorting a singleton,
call insertion sort for 2 through 20 rows, and use a GOT slot for
21 or more. Set rows have stride 32. Leaf allocation is 288 bytes
with count at +274. The marker at 0x3892729 is 24. The other stride
is 72, the allocation 808 bytes and count at +802. At 0x389349e the
code loads 0x8000000000000002. Both allocation error paths use alignment
eight. [census.json](census.json) retains caller bytes, fields, destination
checks and complete raw comparisons. [bodies.bin](bodies.bin) contains the
unlinked collectors.

## Implementation and comparison

[lib.rs](lib.rs) models BTreeMap::from_iter over VecDeque::IntoIter.
The first type follows the [subdeployer model](../RE-007-node115-dex-registry-identity-batch-10/harness/l/src/dex.rs).
A deploy action includes fifteen unit alternatives and a nested eight-way
star action. Removing the last star alternative changes only byte +173
of the collector from 24 to 23. With all eight, the 440-byte small sort
at 0x4370b40 matches raw. The vector drop at 0x3da3f60 also agrees and
calls the inner iterator step at 0x39094e0. Its object FDE has four
extra trailing DW_CFA_nop bytes.

For the second key the [sort layout](../RE-002-node115-hashbrown-sort-keys-raw/keys.rs)
combines a boolean alternative with a word and three-way choice.
The 56-byte value combines a ring-or-tree map and three words, guided
by the [row cleanup](../RE-001-node115-foundation-nested-row-cleanup/)
and [bulk loader](../RE-001-node115-alt-l1map-library/) models.
All 638 bytes of 0x43716a0 and all 2236 bytes outside 29 fields of
0x3565200 agree. The eight-unit control emits 1486 collector bytes.
These are representative layouts. The private types remain inferred.

The two independent builds agree. Each full collector STT_FUNC is checked
against its FDE. Thirty four-byte PLT32 or GOTPCREL fields with addend -4
are excluded across the pair. Every symbol and encoded destination is
checked, including resolutions of 0x64e9018 and 0x64e9010 to 0x36e4c50
and 0x36e49f0. The loader adds PC32 assertions and Locations. The
verifier checks CFI and applicable LSDA, rejects both length changes,
a one-byte shift and a bit flip at each collector byte, and rejects
substitution of a code address for either indirect sort slot.

## Results and limitations

Two new dependency windows. Eight positive helper comparisons are
supporting evidence only. No helper, caller, twin or gate credit.
The two vector converters differ in size, as do the set bulk loader
and nested map vector drop. See the log for all four misses. Transitive
calls, other data and vtables, allocator identity, CIE placement, original
crate partitioning, runtime and whole-ELF identity remain open. Next
isolate the inner map destructor to test whether 0x3da7270 shrinks from
934 to 340 bytes.
