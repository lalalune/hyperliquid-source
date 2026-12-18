# RE-006 #3915 · Priority ranges at 0x2dbd590 and 0x4dce580

Orderbook, Linux x86-64 node #115, ELF virtual addresses.
Target artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline 92966d3548, MIT [priority map](../RE-006-node115-priority-range/crate/).
Static analysis only. No captured code or compiled probes run.

## Question and evidence

Can one build reproduce the constructor and both endpoint searches on the
compact and tree paths? The previous [551-byte candidate](../RE-006-i3915-orderbook-rebuild-priority-range-body/README.md)
left dispatch, stores and tree comparison unresolved.

* The FDEs cover [0x2dbd590,0x2dbd7ba) and [0x4dce580,0x4dce7aa).
  Callers 0x23ebea0+0x2abf and 0x23f0a80+0x2f95 call the former,
  then 0x262dc90 thirteen bytes later. 0x5911890 and 0x5911b30 call
  the latter at +0xde, then 0x4e188f0 at +0xe8. Both next functions
  were already registered. These are decoded edges, without a claim
  about complete caller CFGs. Each constructor has 166 instructions
  reachable from entry with calls treated as returning.
* The tags at rdx and rdx+24 select included, excluded and unbounded
  endpoints (0, 1, 2). The two excluded case compares with setae
  at +0x54 and +0x5e. Other bounded pairs use seta at +0x98 and
  +0xa1. The low word at key+8 sorts descending, the qword at key+0
  ascending. These correspond to reversed u32 priority then u64 order ID.
  Reversed bounds and equal doubly excluded bounds go to tag 0 at
  +0x174 before the map lookup. An unbounded start passes +0x8a
  to +0xb2 on the included-end path.
* The zero-minus-capacity overflow test at +0xb8 selects tree storage.
  A missing root bypasses the tree search. Both tree exits set tag 2.
  Compact start excluded and end included count keys less than or equal
  to the endpoint. The other two searches count strictly smaller keys.
  The compact check at +0x172 accepts equal indices. The resulting
  empty slice pair still gets tag 1 at +0x1ef. End beyond length
  takes the failure edge at +0x191. Each row occupies 24 bytes.

## Implementation and comparison

[range.rs](range.rs) replaces only the range method in a temporary copy
of the MIT map. It separates the unbounded-start check and maps a
checked optional slice iterator into the result. [verify.py](verify.py)
retains the probe roots, omits the external allocator and explicitly
compares priority before order ID in PartialEq. These are build
hypotheses. No original source syntax or allocator is established.

Two fresh object builds agree. The same specialization is placed twice.
The two disjoint constructor FDEs agree on 526/554 and 530/554 bytes
before placement, 554/554 each after five PLT32, one PC32 and one
GOTPCREL field per body. Zero masks. Register just these two windows
(1,108 bytes, one specialization). The four 390-byte partition extents
are raw equal. The tree searches at 0x1d67720 and 0x4d3a440 match
all 1,760 bytes each after 18 fields per body. These six helper
extents are already registered and receive no new credit. All eight
CIEs and CFI streams agree including padding, with frame references
resolved separately. None has LSDA.

Placement uses compiler records and S+A-P with bindings observed in
the node. Linked addresses are inputs. Each PLT32 symbol resolves to
a compared same-build function, including the two pairs of partition
aliases. Both tree jump table blocks match after 16 PC32 placements
each. The verifier checks each table target against decoded instructions,
both panic literals, relocated source paths and line/column records,
and the unique GOT slots for slice_index_fail and panic_fmt. The two
slice Locations have identical content at different addresses.
These bindings do not independently predict the link layout.

[windows.json](windows.json) retains raw functions, fields, helper data,
CFI, input digests and the failed derived-equality tree. [offline.log](offline.log)
records all placement results. [bodies.bin](bodies.bin) contains the placed
constructors in the order above. Deriving PartialEq instead reproduces
205 differences outside the 72 tree relocation bytes at both addresses.
Swapping strict and inclusive searches, truncating a constructor, changing
a comparison, branch, tag, displacement or CFI byte is rejected.

## Reproduce

From the repository root on Linux x86-64 with work/ available, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. The script invokes rustc
directly with edition 2024, -O, overflow checks, ThinLTO, six codegen units
and object emission. No dependency resolution or linking is required.

```sh
p=research/work-items/RE-006-priority-range-2dbd590
python3 -B "$p/verify.py" --rebuild >work/rebuilt-priority-range.log
cmp work/rebuilt-priority-range.log "$p/offline.log"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_priority_range_115 -v
```

Initial generation uses --write, registration --register. Default replay
reads the saved objects. This comparison leaves the remaining callers,
transitive panic paths, other data, vtables, full component denominator
and whole ELF open. No gate change. Next resolve the nested priority
iterator cleanup inside 0x2480ed0.
