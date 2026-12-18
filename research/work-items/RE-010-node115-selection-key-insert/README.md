# RE-010 #3924 · Selection key insertion at 0x51d26b0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e581b217f3. Static ELF virtual addresses. Action dispatch
callers, foundation rust-alloc dependency. This tests the
[application-key inference](../RE-002-node115-sysroot-residual-census/residual-verdicts.json)
against the actual alloc specialization reached via BTreeSet::insert.
The comparison follows the [set attribution](../RE-010-node115-action-dispatch-owner-corrections/README.md).
The application defines the key ordering and alloc implements the tree.

## Evidence

Four callers of one complete FDE at 0x51d26b0..0x51d28cc (end
exclusive) supply two kinds of 16-byte keys. These are selected
cross-references. The caller count for the whole image is open.

| Selector start | Direct call | Key word, payload |
| --- | --- | --- |
| 0x52564e0 | 0x52568a2 | 6, low byte of R14 |
| 0x5256bd0 | 0x5256f92 | 6, low byte of R14 |
| 0x5434c30 | 0x5434c89 | 4, full R14 |
| 0x59d9710 | 0x59d9769 | 4, full R14 |

Each passes the tree at rsp and a key at rsp+0x80 (HIP3) or
rsp+0x18 ([token selectors](../RE-010-node115-token-selectors/README.md)).
For an existing root the body subtracts two from each first word,
substituting one on borrow. At +0xa0 equal outer discriminants
dispatch through five signed table offsets relative to 0x91dd6c.

| Index | Target | Comparison |
| --- | --- | --- |
| 0, 2 | 0x51d2759 | Unsigned payload at +8 |
| 1 | 0x51d2768 | Signed inner tag then unsigned payload |
| 3 | 0x51d288f | Equal |
| 4 | 0x51d2776 | Byte difference at +8 |

The node length is read at +0xba and children start at +0xc0.
A duplicate exits through 0x51d2891. The absent branch includes
the niche test against 7 at 0x51d27b1 and a 192-byte allocation
for the empty tree. The call at 0x51d2826 reaches 0x4c7c5f0,
a 2,356-byte insert_recursing candidate outside this comparison.

## Implementation and comparison

[insert.rs](insert.rs) retains BTreeSet::insert by address using
the two enums from the MIT [asset-key probe](../RE-010-node115-asset-key-try-fold/keys.rs).
The measured symbol is its BTreeMap<Key, SetValZST>::insert.
With Explicit(bool) the unplaced symbol is 540 bytes. Explicit(u8)
gives 556 bytes. This distinguishes the two proposed types in this
configuration. The source names and complete application type
remain inferred.

[census.py](census.py) compiles twice in fresh directories and
requires identical symbol bytes, fields, data and unwind. One of
45 same-size FDEs agrees outside the seven four-byte fields. Zero
raw-identical and one relocation-qualified body, 512/540 raw and
512/512 outside fields. The PC32 references bind the table, the
32-byte assertion at 0x4585c0 and Location at 0x649a4b0. The
Location has a relative pointer to 0x4344f8. The compiler's R_X86_64_64
reference resolves to the same 91-byte filename ending in
alloc/src/collections/btree/node.rs, line 670 column 9. The verifier
checks all five table relocations against instruction starts, the
PLT32 recursion call and GOTPCREL slots for malloc, allocation failure
and panic. CFA and normalized CIE agree. No LSDA or vtable here.

[bodies.bin](bodies.bin) holds the unplaced body. [census.json](census.json)
retains target code, table, assertion, Location and path in that
order, the object fields and data, callers, both frames and the u8
counterexample. Flipping one bit at each of 540 code and 167 data
bytes fails, as do both one-byte extent errors. Only this FDE earns
text credit. No claim about all recursive writes, linked placement,
full selectors or component identity.

## Reproduce

Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. From the repository root run

```sh
p=research/work-items/RE-010-node115-selection-key-insert
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_dispatch_token_selectors_115 tests.test_action_dispatch_selection_collectors_115 tests.test_action_dispatch_asset_key_try_fold_115 tests.test_bridge_i3917_selection_sets_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --write to regenerate. See [offline.log](offline.log). The script
uses the locked offline jemallocator harness, shared generics with
RUSTC_BOOTSTRAP for types and four probe codegen units with ThinLTO.
These flags reproduce the specialization. Original flags remain
unknown. No captured binary or probe runs. Next resolve how the
other central token selections at 0x2a1eb80 and 0x245b670 split
search from insertion at 0x26d5bb0 and 0x243d590.
