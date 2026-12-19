# RE-001 #3906 · Two 56-byte ring promotions at 0x3884c80 and 0x38859c0

Foundation, rust-alloc dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 01977902f981362759d6b808a9be646dd01fbff2. Can the ring
collectors be reconstructed from their sort and cleanup paths, and
does matching a collector distinguish the order of the key fields?

## Reproduce

From the repository root, use fresh ignored build names. [build.sh](build.sh)
compiles [lib.rs](lib.rs) directly against the Rust 1.95.0 sysroot and the
existing compile-only jemalloc ABI module. It uses optimized 2024 edition
rlibs with overflow checks, embedded bitcode and v0 symbols, eight codegen
units for nested and six for tagged. A ThinLTO driver takes function
addresses and uses true as the linker. No application or captured code runs.
[offline.log](offline.log) records compiler, binutils, Python, pyelftools
and input hashes.

```sh
p=research/work-items/RE-001-ring-rows-3884c80
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" rows-a
bash "$p/build.sh" rows-b
python3 -B "$p/census.py" work/rows-a work/rows-b
for pair in '3bf1740 3bf1e15' '3cdf1a0 3cdf6a6' '3884c80 3884e55' '38859c0 3885b5d' '4371a50 4371b8a' '436d300 436d554' '3da4b00 3da4c14' '39094e0 390988a'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append `--write` to the census command to regenerate retained comparisons.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.

## Observations

All ranges are ELF VAs with exclusive ends. At 0x3bf195b and 0x3cdf33d
the caller requires both a nonzero search result in RAX and unsigned
length at +24 of at least 64. Each copies 32 bytes onto the stack, writes
(0,8,0,0) to the previous container, then calls the collector with RSI
pointing at that copy. The two calls are at 0x3bf19ac and 0x3cdf38d
respectively. [census.json](census.json) retains those sequences.

| Collector | Full FDE range | FDE record | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| Nested | 0x3884c80..0x3884e55 | 0x12166a4 | 414/469 | 409/409 |
| Tagged | 0x38859c0..0x3885b5d | 0x12168c4 | 379/413 | 377/377 |

After vector conversion each has an empty case, skips sorting for one
row, uses insertion sort for 2 through 20 and goes through a GOT slot
at 21 or more. Both compute the end with stride 56. The nested path
requests 584 bytes for a leaf and clears parent/count at +352/+582.
The tagged path requests 632 bytes and clears +176/+626. Allocation
failure uses alignment eight. The empty nested case calls 0x3da4b00
before checking capacity. Tagged cleanup needs only the allocation free.

## Implementation and comparison

Both models use BTreeMap::from_iter over VecDeque::IntoIter. The nested
sort calls memcmp on 20 bytes at 0x4371aec. Vector drop reads a tree
at row +24 and steps it at 0x3da4bb6. The inner iterator reads count at
+230 and follows edges at +232, consistent with a 20-byte key and unit
value. The model uses an inner tree and one additional word. It refines
the [tree-value probe](../RE-001-node115-alt-l1map-tree-values/) using
the inner cleanup. Its vector-input collector at 0x3881a80 shares the
bulk loader, vector drop and small sort but calls a different converter.
With no second iterator consumer the ring collector emits 421 bytes.

The tagged model combines the optional four-word value suggested by
[the caller](../RE-001-node115-foundation-l1map-insert-wave4/) with
the [sort key probe](../RE-002-node115-hashbrown-sort-keys-raw/keys.rs).
At 0x436d480 the long alternative compares the word at +8 before the
byte at +1. A short boolean and a long unsigned word followed by a
three-way choice reproduce all 596 bytes of 0x436d300. Using u8 for the
short form and (u8,u64) for the long form gives the same unlinked
collector but a 533-byte insertion sort. Thus the sort distinguishes
these hypotheses. Original field names and exact types remain unknown.

[bodies.bin](bodies.bin) contains the two unlinked collectors. The census
checks both full STT_FUNC ranges against parsed FDEs, every unmasked byte,
24 disjoint four-byte PLT32/GOTPCREL fields with addend -4, expected symbols,
decoded destinations, relative slots and the unwind PLT and memcmp imports.
CFI and applicable LSDA bytes agree for all nine positive comparisons.
0x3da4b00 has four extra object DW_CFA_nop bytes. Tests reject one-byte
shifts, both length changes, a bit flip at every byte and redirecting
either sort operand directly to the code behind the slot.

## Results and limitations

Only the two collectors are registered. Seven additional full comparisons
support the layouts, with no extra coverage claimed. Nested matches the
small and large sort entries, vector drop, cleanup glue, inner tree drop
and iterator step. Tagged matches the small sort. See the log for exact
ranges and counts. Both vector converters and both bulk loaders differ
in length. Tagged driftsort at 0x36f0020 has equal length but 39 differing
bytes outside object fields, beginning with the branch at +59. Raw
failures are retained. Transitive calls, other data and vtables, allocator
identity, CIE placement, original crate partitioning, runtime behavior and
whole-ELF identity remain open. No gate change. Next test whether separating
the parent-node insertion helper reproduces the shorter 0x35479c0 bulk loader.
