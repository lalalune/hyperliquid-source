# RE-001 #3906 · Validator snapshot subtree clone at 0x39221a0

Foundation, rust-alloc dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8310eb9258. Can a single member layout explain the recursive
tree clone used by the [snapshot publisher](../RE-017-node115-validator-snapshot-publication/)
and distinguish the nested tree and deque paths?

## Reproduce

Use fresh ignored build directories from the repository root. [build.sh](build.sh)
compiles [lib.rs](lib.rs) directly against the Rust 1.95.0 sysroot and
the existing compile-only allocator module. Optimized ThinLTO, v0 symbols,
overflow checks, eight codegen units and a two-unit control. The linker
is true. No linked program or captured code runs. See [offline.log](offline.log)
for versions, hashes and comparison output.

```sh
p=research/work-items/RE-001-snapshot-clone-39221a0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" snapshot-a
bash "$p/build.sh" snapshot-b
python3 -B "$p/census.py" work/snapshot-a work/snapshot-b
for pair in '36cab90 36cb1ac' '39221a0 39228e3' '391db10 391dee2' '4584350 4584832'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use `--write` on the census command to regenerate retained comparisons.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.

## Observations

At 0x36cad4b the publisher selects the active map at +32. Its tree
branch checks length +56 and root +40. With height from +48 it calls
0x39221a0 at 0x36cad73. The flat branch calls 0x457fdc0 at 0x36cad86.

The subtree copies 32 bytes per key. The parent pointer is at node +352,
values start at +360, count is at +1154 and child edges start at +1160.
Internal nodes allocate 1256 bytes. Recursion first uses edge zero at
0x39221d3 and later calls the same function at 0x3922394. These calls
are already resolved within the object and are included in byte equality.

At 0x3922297 the first word of a value selects between two paths.
The high-bit-only sentinel selects a tree. Nonzero length requires a
root and leads to 0x391db10 at 0x39222c4. The other path calls 0x4584350
at 0x39222eb. The leaf path repeats the choice at 0x39225ec and
0x392260b. Both paths copy a 20-byte field at +32 and another at +52.
The nested tree has 20-byte entries starting at +96 and eight-byte
words starting at +8. The nested deque scales its length by 32.

## Comparison and controls

| Role | Full ELF extent, exclusive end | FDE | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| Member subtree | 0x39221a0..0x39228e3 | 0x1226200 | 1713/1859 | 1711/1711 |
| Nested tree | 0x391db10..0x391dee2 | 0x1225cc4 | 886/978 | 886/886 |
| Nested deque | 0x4584350..0x4584832 | 0x12b1774 | 1210/1250 | 1210/1210 |

The representative Rust value is a ring-or-tree map of 20-byte keys to
words followed by two 20-byte arrays. The outer key is a separate
32-byte array. The clone does not establish the semantic names of
those fields or the key order of the nested map.

[bodies.bin](bodies.bin) holds the unlinked member subtree. The two
builds agree on all three full STT_FUNC and FDE comparisons. Only 37
four-byte fields with addend -4 are masked in the root, 11 PLT32, 16
GOTPCREL and ten PC32. [census.json](census.json) records raw bytes,
decoded destinations, symbols, GOT resolutions, assertions, source
locations, CFI and LSDA. The deque object FDE has four extra trailing
DW_CFA_nop bytes. Both tree bodies reject shifted, truncated, extended
and single-bit corruptions at each byte. Switching to two units gives
a 1338-byte outer body, rejected on extent.

Only 0x39221a0 is registered. All helpers already have windows. The
same-build cleanup comparisons remain open. At 0x38f8c30 and 0x34ab8e0
the value drops emit 39 versus 155 bytes each. Outer map drop at
0x38ed690 emits 247 versus 1065, and inner drop at 0x38fe980 emits
845 versus 139. All four misses are retained. The flat publisher
branch, transitive calls, other data, vtables, allocator identity,
original crate boundaries, CIE placement and runtime and whole-node
identity remain outside this result. No gate or first-party change.
