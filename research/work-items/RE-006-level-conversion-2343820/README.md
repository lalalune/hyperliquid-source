# RE-006 #3915 · Level conversions on two orderbook paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `094d4d25d8f42c2fdc46c9a085808a0494e0eba4`. Static analysis at ELF VAs.
The five functions are **rust-alloc dependencies** of orderbook entry.
No component gate or first-party byte credit is requested.

## Evidence

Do the two entry specializations really implement the same size transitions?
Starting at the enclosing FDEs in the [priority iterator packet](../RE-006-level-range-23ff510/README.md),
the verifier decodes the following direct calls and checks the entry CFG.
The larger callers have jump tables. Only instruction boundaries and call
destinations are established there.

| Enclosing call | Entry | +0xaf tree to vector | +0x148 search | +0x196 ring to tree |
| --- | --- | --- | --- | --- |
| 0x23ebea0+0x23e1 | 0x2db9e30 | 0x236ca30 | 0x24c8ac0 | 0x23aee20 |
| 0x23f0a80+0x2875 | 0x2db1040 | 0x2343820 | 0x24c8ac0 | 0x23b41d0 |

* Both entries take the tree conversion below 32 (+0x2f through +0x3b).
  Each collector reads the count at +0x40 of the tree iterator, compares
  against floor(isize::MAX/136) at +0x22..+0x2f, uses 8 as the zero-size
  pointer, and calls dying_next at +0x136. The key comes from node
  +0x588+8*i and the 128-byte value from node +128*i. A null handle
  (+0x143) or first value word 2 (+0x1ba) exits the loop. Output advances
  by 136 at +0x220. Entry writes back a zero head and the new length.
* Both entries call the **same** ring search. At +0x39..+0x43 it uses
  signed comparisons against the first key of the second slice, then
  searches the selected span with a 136-byte stride. This distinguishes
  signed key order here, even though the promotion wrapper alone cannot.
  A hit or length at most 63 bypasses promotion at entry +0x14d..+0x15b.
* Promotion calls a collector, branches on zero and one rows, selects
  insertion sort below 21 or driftsort otherwise, allocates a 0x5e8-byte
  node and calls bulk_push. The entry path's size guard means small
  lengths in this generic wrapper need not be reachable from this caller.

## Implementation and comparison

Reuse the existing MIT [priority-range crate](../RE-006-node115-priority-range/crate/roots.rs)
for signed search and demotion, and the [wave 6 workspace](../RE-006-i3915-orderbook-vecdeque-btree-wave6/README.md)
for promotion. Their locked release profiles both use ThinLTO with
tikv-jemallocator, with overflow checks enabled in the former and disabled
in the latter. The wave 6 u64/Val128 type is a layout probe only. Its
field semantics and child specializations cannot be inferred from the
wrapper. The signed i64 model also cannot establish whether zero is a
valid book price.

[windows.json](windows.json) records the hashed inputs, unlinked bodies,
ELF relocation offsets/types/addends/symbols, bindings, target calls,
CFI, LSDA and exact differences. [bodies.bin](bodies.bin) contains the
compiled bodies after S+A-P placement. Two fresh builds agree. On this
five-FDE denominator, one 357-byte search is raw-equal without placement,
two 742-byte demotions are exact after 13 placements each, and two
435-byte promotions are relocation-qualified after 10 placements each.
That gives 2,695 equal bytes out of 2,711 after placement. The search is
counted once. Each pair has distinct disjoint target extents. Before this
packet none of the five was registered on the base. At b05d9547d5,
the differing-callees shard already covers both promotions. Their
comparison records remain supplemental. Only the shared search and
two demotions enter the orderbook shard (three rust-alloc windows,
1,841 bytes).

GOT bindings require unique RELATIVE slots. The resume stub is checked
against the ELF jump slot. Direct helper assignments use catalogue anchors
and the entry +0x115 iterator-drop call at 0x2480ed0. These are candidate
link assignments checked by comparison, without an independent prediction
of all twin choices. In particular the drop body remains open. Four
unplaced PLT32 fields are masked, +0x2d and +0xed in each promotion.
The observed destinations are 0x2351290 / 0x1d33ec0 and 0x2347e70 /
0x1cf6810 respectively. The two collector FDEs at 0x2351290 and 0x2347e70 are
1,035 bytes each, unlike the wave 6 probe's 676-byte collector.
No transitive helper, global data, vtable or whole-ELF claim.

All FDE lengths, CFI programs and four LSDA payloads agree. Separate
checks resolve the target PC, CIE, LSDA and personality pointers. The
CIE comparison excludes the relocated personality reference. See
[offline.log](offline.log) for addresses, sizes, negative controls
(truncation, opcode/constant, binding, CFI and LSDA mutations, and
removing the masks) and three tests of the independent map model.
The split ring crosses the signed boundary. Other fixtures cover a
64-row hit versus miss and trees of lengths 0, 1, 31 and 32.
They do not execute the node.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0, pyelftools 0.33,
Capstone 5.0.7 and cached locked dependencies. Four Cargo jobs per
sequential build. Default replay uses saved objects. Use `--write` to
regenerate the records from two builds, or `--rebuild` to compare them.

```sh
p=research/work-items/RE-006-level-conversion-2343820
python3 -B "$p/verify.py" --rebuild >work/level-check.log
rustc +1.95.0 --edition=2024 --test "$p/boundary.rs" -o work/level-tests
work/level-tests --test-threads=1 >>work/level-check.log
# Ignore only the Rust test runner's wall time.
sed 's/; finished in [0-9.]*s$//' "$p/offline.log" >work/level-expected.log
sed 's/; finished in [0-9.]*s$//' work/level-check.log | cmp - work/level-expected.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --register
make catalogue
make verify catalogue-check
```

Next reconstruct the 1,035-byte collectors using the nested level-drop
layout and check both bulk_push bindings against their tree cleanup paths.
