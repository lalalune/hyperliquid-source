# RE-009 #3923 | History B-tree bulk insertion at 0x1ce5a90

Component abci, rust-alloc dependency. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8a98202ef3 and the sibling history promotion comparison.
Static ELF virtual addresses. One new window. No gate change.

## Observations

The call chain from record 0x2754c70 to insert 0x2dbe650 to promotion
0x23adf90 reaches this function at 0x23ae075. [compiled.json](compiled.json)
retains each call instruction, the comparison and the source and target
bindings. The complete .text FDE is [0x1ce5a90, 0x1ce637a). The function
descends through children at +0x380, compares pending state against 3
at 0x1ce5bf9 and the next value against 2 at 0x1ce5c24. At 0x1ce5e27
the count is compared with 11. The right-edge rebalance calls 0x1cbb680
at 0x1ce6247. The assertion paths compare by content, including
`len > 0` and `idx < CAPACITY` and the rustc btree/node.rs Locations
at 367:9, 698:9 and 240:77.

## Reconstruction

[bulk.rs](bulk.rs) instantiates standard-library bulk_push through
deque collection into BTreeMap. The value uses the history model
from [entry cleanup](../RE-009-node115-abci-history-entry-cleanup/README.md).
The source adapts the repository's MIT first.rs probe for
[map conversions](../RE-009-node115-abci-outcome-map-conversions/README.md).
The 72-byte value layout, field types and build partition are inferences.
The earlier promotion build emits 4,442 bytes for this callee.

Keeping split_off, pop_first, pop_last and append available with four
codegen units gives the complete 2,282-byte rustc symbol in [bodies.bin](bodies.bin).
The reference from BTreeMap::from_iter distinguishes this instance
from the one reached by append. It agrees raw at 2,162 positions and at all 2,158 positions outside
31 four-byte ELF PC32, PLT32 and GOTPCREL fields. Each has addend -4.
The verifier binds the object references to decoded destinations,
checks allocation and panic slots through RELATIVE records, and reads
the unwind import through its PLT entry. No observed vtable reference.
The CIE and FDE reference checks resolve personality, start and LSDA
addresses before comparing the frame programs. FDE 0x10aa26c and the
96-byte LSDA at 0x1c3ab8 agree.

All seven distinct direct local callees also match outside their own
RELA fields in this build. Their symbols are selected by the actual
references. The verifier checks those operands and literal bindings too.

| Callee | Role | Equal outside RELA |
|---|---|---:|
| 0x246e590 | row tree drop | 825/825 |
| 0x246e3a0 | member tree drop | 135/135 |
| 0x2447f90 | member iterator step | 906/906 |
| 0x2823a70 | pair vector iterator drop | 168/168 |
| 0x1c5f0d0 | pending value drop | 192/192 |
| 0x1cbb680 | bulk_steal_left | 883/883 |
| 0x1c59ef0 | DedupSortedIter drop | 64/64 |

The vector iterator calls 0x2782c30. This second-level value drop
also matches in the four-unit build (192/192 outside six fields).
The earlier five-unit build without append reproduces bulk_push and
the vector iterator. It fails on this second-level value drop,
whose corresponding 216-byte LLVM copy has a first relocation at +40
versus +27 in the node. The emitted copy for 0x1c5f0d0 matches the
layout at both addresses but the iterator references the other copy.
The [separate entry build](../RE-009-node115-abci-history-entry-cleanup/README.md)
covers 0x2782c30. The control records the mismatching field map separately. LLVM promotion suffixes are stripped for reporting after
exact symbol lookup. No helper or twin receives additional credit.
All eight helper frame programs and the six helper LSDAs also match.
For the two zR frames (0x246e3a0 and 0x1cbb680), the CIE agrees raw,
the verifier resolves the CIE pointer and start at FDE +4 and +8 and
every other byte agrees. Downstream implementations, linked
placement, the original crate graph and whole-component identity are open.

## Reproduce

From the repository root with Linux x86-64, Python 3.12, Capstone 5.0.7
and rustc 1.95.0. No Cargo dependencies or captured execution.

```sh
D=research/work-items/RE-009-node115-abci-history-bulk
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

The verifier invokes `rustc +1.95.0 --edition=2024 -Copt-level=3
-Coverflow-checks=yes -Awarnings -Clto=thin -Ccodegen-units=4 --emit=obj
--out-dir <temporary> bulk.rs`. Two builds agree. Without append the
four-unit probe emits 1,797 bytes. Removing both end operations with four units
gives 2,306 bytes and 28 fields, missing the pending-value cleanup
shape. Opcode mutations fail comparison. Changing any relocation
displacement changes its decoded destination. Mutations of the 3, 2
and 11 comparisons fail independently. See [offline.log](offline.log).
Next compare the allocation error path through GOT slot 0x64df490.
