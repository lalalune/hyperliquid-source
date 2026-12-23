# Which source gives serde's list reader for buffered content at 0x3b68f50?

Library code reached by the action readers, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`0x3b68f50..0x3b6910d` (445 B) is serde 1.0.229 `ContentVisitor::visit_seq`, which collects a list into
`Vec<Content>`. The rebuilt body is equal outside its 10 relocation fields: 405 bytes before placement and all 445
after it. The unwind program and call sites are equal, no other function has this shape and both one-byte shifts fail.

It came out of a sweep of the family-b harness over 2, 4, 8, 32 and 64 codegen units. The harness has three
instances of this function. One of them has this body with 4 units. With 16 units, the control, none has its length.

## Commands

```
bash research/work-items/RE-004-fees-content-seq-visitor/build.sh
python3 -B research/work-items/RE-004-fees-content-seq-visitor/census.py
```

`build.sh` copies the harness of RE-002-node115-serde-family-b, applies `bytes.patch` of RE-004-fees-tracker-readers
and builds it twice plus the control: rustc 1.95.0, ThinLTO, overflow checks. The two builds are identical.
`offline.log` is the output of `census.py`. Nothing here runs the node.

## Limits

- In the registered body each symbol has one address. The shared comparator asks the same of every callee, and here
  that fails: the recursive drop of `Content` exists twice in #115 (0x3b62630 and 0x3d91100) and the copies call each
  other, where the harness has one. `census.py` reports 0x3b62630 and 0x3b64e90 for this and gives them no credit.
