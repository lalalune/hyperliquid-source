# RE-001 #3906 · Reference mark average clone at 0x39228f0

Foundation, rust-alloc dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. Does one moving average representation explain
both storage branches cloned by the [reference mark calculation](../RE-010-node115-reference-marks/)?

## Reproduce

Run at the root with fresh build directories. [build.sh](build.sh)
compiles [lib.rs](lib.rs) against the Rust 1.95.0 sysroot with the
existing allocator shim, optimized ThinLTO, v0 symbols and overflow
checks. The linker is true. Neither probe nor captured code runs.
See [offline.log](offline.log) for versions, hashes and raw counts.

```sh
p=research/work-items/RE-001-mark-average-39228f0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" average-a
bash "$p/build.sh" average-b
python3 -B "$p/census.py" work/average-a work/average-b
for pair in '4479c90 447ab79' '39228f0 3922d37' '45808b0 4580c21' '38ed600 38ed68b'; do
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

At 0x4479cba the caller tests the word at +504. On signed overflow
the tree path checks length at +528, requires a root at +512 and
passes height from +520 to 0x39228f0 at 0x4479cee. The flat path
calls 0x45808b0 at 0x4479d01 with the storage address at +504.

The tree's parent pointer is at node +528, keys at +536, count at
+626 and edges at +632. The internal loop from 0x39229c5 reads the
eight-byte key, a 16-byte prefix, a double at +16, a four-byte
tail at +40 and words at +32 and +24. These values survive the
recursive call at 0x3922a11. The first child uses 0x3922923. The
leaf loop at 0x3922b90 copies the same fields without recursion.

## Inference and comparison

The [average model](../RE-005-i3912-indexmap-clones/harness/l/src/small.rs)
and [map owner](../RE-005-i3912-indexmap-clones/harness/l/src/oracle_hip3.rs)
suggest two accumulators, duration, optional time and sample count.
The Rust model uses three floating-point fields including a duration
wrapper, a word count and a 12-byte optional time represented using
a nonzero word and two other 32-bit words. A representative u64 key
suffices for the clone. No claim about time encoding, arithmetic,
key ordering or the original private types follows from these copies.

| Role | Full ELF extent, exclusive end | FDE | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| Tree | 0x39228f0..0x3922d37 | 0x1226254 | 1003/1095 | 1003/1003 |
| Deque | 0x45808b0..0x4580c21 | 0x12b1288 | 837/881 | 837/837 |

Two independent four-unit builds agree. [bodies.bin](bodies.bin) retains
the unlinked tree. [census.json](census.json) records target bytes, helper
pairs, references, caller bytes and unwind data. Only 23 disjoint four-byte
compiler fields with addend -4 are excluded in the tree. Both recursive
calls are fixed bytes. Replay verifies every encoded destination, symbol,
relative slot, assertion, Location with relocated path, dynamic import,
CFI and applicable LSDA. The tree object has four extra trailing
DW_CFA_nop bytes. Controls reject shifts, both length changes and a
bit flip at each byte. With two units the tree emits 1105 bytes.

Only the tree is registered. The deque already has a window. The map
cleanup 0x38ed600 emits 849 bytes versus 139 in the target. Its two
calls are checked as destinations only. Remaining gaps include this
destructor, transitive iterator calls, other data, vtables, allocator
identity, original crate boundaries, CIE placement and whole-ELF
identity. No first-party or acceptance change.
