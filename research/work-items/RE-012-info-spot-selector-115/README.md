# RE-012 #3921 · spotDeployState row selection

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `49164dcff88874087bd657a574e597c929f5dc32`. Static analysis only.
Which rows enter the 216-byte vector consumed by the
[Info API cleanup](../RE-012-info-response-vectors-115/)? The
[location ledger](../RE-001-node115-fde-component-ownership/location-functions.tsv)
assigns the collector and its row builder to assets. This cross-component
comparison adds no window, duplicate credit or acceptance gate.

## Observations

Unrebased ELF VAs, exclusive ends. The [query map](../RE-015-node115-info-api-query-map/)
labels the caller at 0x2a5b8c0. Calls at 0x2a5ba85 and 0x2a5bcd9 both
pass rsp+0x38 for the output and rsp+0xb0 for the 72-byte iterator.
The [record](comparison.json) includes both call sequences, the complete
target body, FDE coordinates, raw compiler bytes, all references and
the result after placement. These are two sites in one caller. No claim
of exhaustive incoming references is made.

The FDE at 0x10fec78 spans 0x2379dc0..0x237a1b7, 208 instructions.
Both input paths store r15 at +0 and +48, copy a 20-byte key at +8,
set the starting index at +32 to zero and take the exclusive end at
+40 from a different object (+0xb8 through r13 or r12). The remaining
two context words at +56 and +64 come from that object pointer and rax.

* The index advances before the lookup. Start >= end skips the lookup.
  Each index must be below the count at metadata+40. Crossing that
  boundary reaches the [unwrap location](../RE-001-node115-loc-edge-237a13c/)
  for l1/src/spot_meta.rs:119:33 via 0x237a13c or 0x237a149.
* The backing pointer at metadata+32 addresses 344-byte records.
  Zero at +322 skips a record. The two PCMPEQB operations compare
  16 and four bytes starting at +323. PAND and PMOVMSKB require all
  16 mask bits. The final four comparisons share the low four bits.
* On equality, calls at 0x2379eab and 0x237a039 pass the original
  index in rdx to 0x2a918f0. A first result word of 2 skips that row
  and continues the scan. Otherwise the code keeps that word and
  copies the remaining 208 bytes. Before the first accepted row,
  exhaustion returns capacity 0, pointer 8 and length 0.
* The first hit allocates 864 bytes for four rows. Later hits compare
  length to capacity at 0x237a078, call 0x231e050 on equality with
  additional count 1, alignment 8 and stride 216, then append at
  base + 216 * length and increment length. The caller's selection
  bound and the metadata lookup bound are distinct.
* All eight LSDA call-site rows agree. The reserve failure path at
  0x237a16a drops the pending row then the vector. Allocation failure
  cleanup at 0x237a18a drops the first row only. The later builder
  and unwrap paths converge on vector cleanup at 0x237a1a4. The two
  cleanup callees are 0x2311400 and 0x2315400.

## When does the builder reject a row?

The builder FDE at 0x116fec4 spans 0x2a918f0..0x2a92959. The recorded
scan starts at 0x2a9201d. Its input at rsp+0xc0 comes from the checked
344-byte row at 0x2a9191c..0x2a91932. The code reads a count at +96 and
a pointer at +88. A zero count jumps to 0x2a92196 and bypasses the
lookups. Otherwise it allocates and copies count × 8 bytes. The third
context word supplies the index at 0x2a9207e. Each iteration loads the
next eight bytes and places them at rsp+0x188.

| Index | Lookup | Miss | Hit |
|---|---|---|---|
| First word 0x8000000000000000 | Null root at +8 skips the search. Otherwise 0x2a920e2 calls 0x35bd800 with root, height and key. | Nonzero byte at rsp+0x130 | Zero byte |
| Other | 0x2a92106 calls 0x455be80 with the index and key. | Nonzero rax | Zero rax |

A miss or null root reaches 0x2a920a0. It advances by eight, continues
at 0x2a920b4, or exits at 0x2a921a7 after the final miss. Both hit
edges reach 0x2a92110, reload the original output pointer saved at
0x2a91960 and store 2 at 0x2a92115. The following path releases the
copy and conditionally frees three earlier allocations with element
widths 20, 16 and 32 before returning via 0x2a926c1. The successful
projection instead writes rbx at 0x2a9264e and xmm1 at +8. The latter
comes from a conditional integer conversion and division at 0x2a923b3
through 0x2a923eb on the present branch. These observations motivate
an optional floating-point field. The checker rejects inversions at
six branches covering empty input, exhaustion, representation, null
root and both hit tests.

Two independently compiled search instantiations support the membership
interpretation. The tree returns tag zero on equality at 0x35bd879
and one on an exhausted leaf at 0x35bd88b. The deque uses 40-byte
entries, compares the leading word and returns zero on equality in
either slice. These are complete FDEs with no code relocations or LSDA.

| ELF extent | Rust 1.95.0 search | Raw equal | CFI bytes (object / node) |
|---|---|---:|---|
| 0x35bd800..0x35bd892 | BTreeMap search_tree | 146/146 | 3 / 3 zero bytes |
| 0x455be80..0x455bf9c | VecDeque binary_search_by | 284/284 | 3 / 3 zero bytes |
| 0x24c5280..0x24c53a1 | VecDeque binary_search_by, scalar | 289/289 | 3 / 3 zero bytes |

All three addresses already belong to dep-rust-alloc-01. The reader checks
the entire object symbol, FDE extent and raw bytes against the node
and rejects a shifted target for each.
No second allocation of these windows is requested.

## Optional amount and scaling

On the path that passes the key scan, 0x2a922b0 reads the index at
state +0x590. A tree with a null root reaches 0x2a92400. Tree descent
is inline here. The other representation calls 0x24c5280 at 0x2a92352
with the row index saved at rsp+0x78. A miss or an out-of-range index
at 0x2a92369 leaves ebx zero. A hit adds the ring head, wraps at
capacity and addresses the second word of a 16-byte pair. The two hit
paths converge at 0x2a923a0. The code converts the unsigned word to
binary64 with constants at 0x451210 and 0x450170, divides by the scale
indexed by the byte at record +0x49 and sets ebx to 1. A missing amount
can thus still yield a row. This differs from the earlier exclusion hit.

The same scale table base is referenced at 0x2a923df and 0x2a924e6.
The static Rust array agrees with all 2,048 bytes at 0x7cab68..0x7cb368.
Both 16-byte conversion constants also agree. Repeated multiplication
by 10.0 starting at 1.0 reproduces the stored rounding. Rounding the
exact integers 10^i to binary64 differs for 195 indices, first at 25.
The record includes both boundary values and the 24/25 transition.
The checker also inverts the null-root and scalar miss tests. The
scalar search comparison covers the complete standalone deque helper.
The inlined tree, the amount projection as a whole and the second
scale consumer have no separate code match claim.

## Comparison and limits

The independent [Rust probe](src/lib.rs) models a range filter, a
fallible selection step and Vec collection. The owner interpretation,
Option types, first word niche, unused bytes and zero-sized context
are layout hypotheses. The 961-byte partial builder models the copied
key scan and optional amount and uses
an external Rust continuation for the remaining projection. The object
inlines tree descent and calls both deque searches. The independent
out-of-line tree body matches the callee in the node. The 4,201-byte
target builder remains unmatched, including earlier projections, final
field construction and cleanup. A Vec at +80 and four opaque words
per index value are hypotheses. The scan only establishes pointer and
count offsets, stride and key comparison.

An initial standard filter/filter_map probe emitted 993 bytes and
omitted the three adjacent reference stores. Explicitly borrowing
the predicate and mapper in try_fold reproduced the observed layout.
Two clean staticlib builds give the same complete object function.
925/1,015 bytes agree directly and 1,003/1,015 agree after 20 actual
compiler relocation records, with no masks. The formula is S + A - P,
A = -4. Destinations use target-informed direct addresses, import
slots and the source descriptor. The source path itself differs.
The checker verifies the slots and descriptor against .rela.dyn.

This remains **unmatched**. Twelve instructions between 0x2379f7a
and 0x237a0f4 exchange r12 and r15 in the second scan. The operand
check describes these discrepancies without changing the byte counts.
The collector object CFI has four extra trailing DW_CFA_nop bytes. The 49-byte LSDA prefix agrees, with
three further zero alignment bytes in the object section. The replay
rejects a shifted boundary, corruptions of each placement and five
inverted branches covering bounds, presence, key, result and growth.
CIE and final linker layout, allocator and reserve internals, full
caller, builder, data and global ownership remain open. No vtable
reference is observed here. Next trace the earlier nested lookup at 0x2a91ad0
and the source of the second scaled value at 0x2a92513.

## Reproduce

Run from repository root on Linux x86-64. Rust 1.95.0, LLVM 22.1.2,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. The lockfile pins
the allocator for the probe. No node, visor or compiled probe is run.
See [offline.log](offline.log). Use fresh build directories.

```sh
p=research/work-items/RE-012-info-spot-selector-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --check --manifest-path "$p/Cargo.toml"
for d in work/i11c work/i11d; do
  cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --target-dir "$d" --offline --release --locked -j 5 -- -C save-temps
  python3 -B "$p/compare.py" "$d"
done
make verify catalogue-check
```
