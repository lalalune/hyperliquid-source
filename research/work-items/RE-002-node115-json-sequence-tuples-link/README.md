# RE-002 · Sequence and tuple readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild 25 deserialize_seq methods and one two-element tuple
deserializer. The [windows](windows.json) retain their
[Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/)
IDs. Recheck all 26 prior compiler slices and field geometries.
Strip only LLVM suffixes for the census lookup. The 13
compiler sections and their aliases describe synthetic probe
types. No concrete payload type is claimed.

## Fixed references and data gaps

* Verify the 26 starts through 24 separate callers. Recheck
  the [lookahead](../RE-002-node115-json-container-lookahead-link/),
  [reader helpers](../RE-002-node115-json-reader-error-copies-link/),
  [peek_invalid_type](../RE-002-node115-json-invalid-peek-link/),
  [end_seq](../RE-002-node115-json-parser-terminators-link/),
  [ErrorCode cleanup](../RE-002-node115-wave20-alloc-panic-link/)
  and [fix_position](../RE-002-node115-json-position-errors-link/)
  against signed node #115. Use [external slots](../RE-002-node115-thinlto-external-slots-link/)
  for the allocator, unwind and panic references.
* Confirm the invalid_length call pair in the disjoint tuple
  reader at 0x1de1a00. Check its repeated reference to the
  recursion position at de.rs line 1750 column 17 and the
  reader position supplied by the lookahead.
* Retain the **read.rs line 597 versus line 570** discrepancy
  in `anchors.positions`. The recorded line and column at
  the recursion site agree. The [release survey](../RE-002-node115-serde-json-release-sites/)
  limits the source-position claim. This replay measures
  linked function bodies. It leaves original source release,
  static data and whole-ELF equivalence open.

## Independent candidate sets

Scan 104,564 other FDEs of 64 to 1,024 bytes and require
decoded direct transfers to the specified helpers.

| Role | Disjoint evidence | Candidates |
| --- | --- | ---: |
| Result cleanup | At most 192 bytes and reaches ErrorCode cleanup | 276 |
| Sequence visitor | At least 192 bytes and reaches has_next_element, or 292 bytes with one intervening visitor | 208 |
| Boolean payload | At least 400 bytes and reaches peek_error | 376 |
| Number reader | [Verified 389-byte methods](../RE-002-node115-json-number-visitors-link/) | 2 |
| Growth slot | Relative relocation to a verified 138-byte [VecDeque grow](../RE-002-node115-hashbrown-collections-deque-link/) | 7 |
| Sequence vtable | Verified formatter for a sequence | 474 |
| Tuple vtable | Verified formatter for a tuple of size 2 | 1,623 |

The formatter check follows the compiler vtable's relocation
at offset 24 into the appropriate codegen unit. Check the
unit visitor size, alignment and null drop entry. Test
complete 25-byte formatter bodies in other FDEs with the
compiler literal. Each text has eight matching formatters.
Collect each table with matching header and a relative
relocation to one of those formatters. No helper, vtable,
formatter or payload receives extra credit.

## Product selection

Freeze all candidates and fixed fields before comparing
measured code. Each axis in the [comparison](linked-comparison.json)
records indices of fields sharing one symbol. Require
nonoverlapping four-byte operands. For each axis vary its
candidate while keeping all other axes at their first
entries. Store the full-body mismatch counts as one byte
per trial in `scores_hex`.

For N axes, sum the N corresponding scores and subtract
N−1 copies of the shared first-candidate score. This counts
every mismatch once because each axis changes only its own
disjoint fields. Convolve the counts to keep the histogram
for the full Cartesian product. Require exactly one zero and
verify the selected full bytes. Twenty-one methods have three
axes and five have four. In bounded samples compare each
cell against brute force and reject both no winner after
corruption and multiple winners after repetition. All 868
cell checks agree.

The 915,622,246 losing combinations give 12,536,973,288
differences. The 26 winners use 12 distinct cleanup methods.
All choices from these pools are whole-body selections.

## Results and controls

Compiler bodies agree on 12,799 bytes. Applying 273 PLT32,
106 PC32 and 176 GOTPCREL fields gives **14,969 of 14,969**
with no masks. All 26 CIE and FDE checks pass, including
1,496 bytes of LSDA comparisons. Shifting each binding by
eight gives 577 differences. All 15,833 alternate bindings
fail with 49,021 differences. Every shifted start and
single-byte compiler perturbation fails comparison or
invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs
for the Wave 20 A harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-sequence-tuples-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 A compiler
roots. Neither node nor harness ran. Other serializers, helper
bodies, data placement and whole-ELF equivalence remain open.
